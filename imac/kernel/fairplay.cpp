// SPDX-License-Identifier: GPL-3.0-or-later

#include "fairplay.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__aarch64__) && defined(__ARM_FEATURE_CRYPTO)
#include <arm_neon.h>
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "aks_crypto.h"
#include "log.h"
#include "macho.h"
#include "path.h"
#include "shm.h"

namespace idroid::fairplay {

namespace {

constexpr size_t kMaxKeybagEntries = 128;
constexpr size_t kMaxExecMmaps = 256;

struct SharedKeyEntry {
  bool used = false;
  bool has_sinf_hash = false;
  uint8_t sinf_sha256[32] = {};
  uint8_t key[16] = {};
  uint8_t iv[16] = {};
  char guest_path[512] = {};
};

struct SharedKeybag {
  shm::Lock lock;
  uint32_t next_evict = 0;
  SharedKeyEntry entries[kMaxKeybagEntries];
};

SharedKeybag* g_keybag = nullptr;

// Fork-safe spinlock protecting the per-process exec_mmap table. Because only short kernel-side
// mmap/munmap/exec/mremap_encrypted paths acquire it and fork_guest() runs synchronously on the
// calling guest thread, an atomic_flag avoids pthread_mutex fork-reinit hazards.
std::atomic_flag g_mmap_lock = ATOMIC_FLAG_INIT;

struct SpinHold {
  std::atomic_flag& f;
  explicit SpinHold(std::atomic_flag& flag) : f(flag) {
    while (f.test_and_set(std::memory_order_acquire)) {
#if defined(__aarch64__)
      asm volatile("yield" ::: "memory");
#endif
    }
  }
  ~SpinHold() { f.clear(std::memory_order_release); }
};

ExecMmapRecord g_exec_mmaps[kMaxExecMmaps];
size_t g_exec_mmap_count = 0;

bool pread_exact(int fd, void* dst, size_t len, uint64_t off) {
  auto* p = static_cast<uint8_t*>(dst);
  size_t done = 0;
  while (done < len) {
    ssize_t n = pread(fd, p + done, len - done, static_cast<off_t>(off + done));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    done += static_cast<size_t>(n);
  }
  return true;
}

bool read_small_file(const char* host_path, std::vector<uint8_t>* out, size_t max_bytes = 1024 * 1024) {
  int fd = open(host_path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      static_cast<uint64_t>(st.st_size) > max_bytes) {
    close(fd);
    return false;
  }
  out->resize(static_cast<size_t>(st.st_size));
  bool ok = pread_exact(fd, out->data(), out->size(), 0);
  close(fd);
  return ok;
}

// ---- AES-128 Key Schedule & Decryption (FIPS-197 + ARMv8 Crypto Extension) -------------------

void aes128_expand_enc_key(const uint8_t key[16], uint8_t rk[176]) {
  static constexpr uint8_t kRcon[10] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};
  memcpy(rk, key, 16);
  for (int i = 4; i < 44; ++i) {
    uint8_t t[4];
    memcpy(t, rk + (i - 1) * 4, 4);
    if (i % 4 == 0) {
      uint8_t tmp = t[0];
      t[0] = static_cast<uint8_t>(aks::crypto::detail::kAesSbox[t[1]] ^ kRcon[i / 4 - 1]);
      t[1] = aks::crypto::detail::kAesSbox[t[2]];
      t[2] = aks::crypto::detail::kAesSbox[t[3]];
      t[3] = aks::crypto::detail::kAesSbox[tmp];
    }
    for (int j = 0; j < 4; ++j) rk[i * 4 + j] = static_cast<uint8_t>(rk[(i - 4) * 4 + j] ^ t[j]);
  }
}

[[maybe_unused]] void aes128_decrypt_block_sw(const uint8_t rk[176], const uint8_t in[16],
                                              uint8_t out[16]) {
  using aks::crypto::detail::gf_mul;
  using aks::crypto::detail::kAesInvSbox;
  uint8_t s[16];
  for (int i = 0; i < 16; ++i) s[i] = static_cast<uint8_t>(in[i] ^ rk[160 + i]);
  for (int r = 9; r >= 0; --r) {
    // InvShiftRows + InvSubBytes
    uint8_t t[16];
    t[0]  = kAesInvSbox[s[0]];  t[4]  = kAesInvSbox[s[4]];  t[8]  = kAesInvSbox[s[8]];  t[12] = kAesInvSbox[s[12]];
    t[1]  = kAesInvSbox[s[13]]; t[5]  = kAesInvSbox[s[1]];  t[9]  = kAesInvSbox[s[5]];  t[13] = kAesInvSbox[s[9]];
    t[2]  = kAesInvSbox[s[10]]; t[6]  = kAesInvSbox[s[14]]; t[10] = kAesInvSbox[s[2]];  t[14] = kAesInvSbox[s[6]];
    t[3]  = kAesInvSbox[s[7]];  t[7]  = kAesInvSbox[s[11]]; t[11] = kAesInvSbox[s[15]]; t[15] = kAesInvSbox[s[3]];
    for (int i = 0; i < 16; ++i) t[i] ^= rk[r * 16 + i];
    if (r > 0) {
      // InvMixColumns
      for (int c = 0; c < 4; ++c) {
        const uint8_t* col = t + c * 4;
        uint8_t* dst = s + c * 4;
        dst[0] = static_cast<uint8_t>(gf_mul(col[0], 0x0e) ^ gf_mul(col[1], 0x0b) ^
                                      gf_mul(col[2], 0x0d) ^ gf_mul(col[3], 0x09));
        dst[1] = static_cast<uint8_t>(gf_mul(col[0], 0x09) ^ gf_mul(col[1], 0x0e) ^
                                      gf_mul(col[2], 0x0b) ^ gf_mul(col[3], 0x0d));
        dst[2] = static_cast<uint8_t>(gf_mul(col[0], 0x0d) ^ gf_mul(col[1], 0x09) ^
                                      gf_mul(col[2], 0x0e) ^ gf_mul(col[3], 0x0b));
        dst[3] = static_cast<uint8_t>(gf_mul(col[0], 0x0b) ^ gf_mul(col[1], 0x0d) ^
                                      gf_mul(col[2], 0x09) ^ gf_mul(col[3], 0x0e));
      }
    } else {
      memcpy(s, t, 16);
    }
  }
  memcpy(out, s, 16);
}

int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool decode_hex_bytes(const char* s, size_t slen, uint8_t* out, size_t want_bytes) {
  if (slen < want_bytes * 2) return false;
  for (size_t i = 0; i < want_bytes; ++i) {
    int hi = hex_nibble(s[i * 2]);
    int lo = hex_nibble(s[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

bool parse_key_blob(const std::vector<uint8_t>& raw, KeyMaterial* out) {
  if (raw.size() == 16) {
    memcpy(out->key, raw.data(), 16);
    memset(out->iv, 0, 16);
    out->has_key = true;
    return true;
  }
  if (raw.size() == 32) {
    // Check if 32 ASCII hex characters -> 16-byte key, else raw 16-byte key + 16-byte IV.
    bool all_hex = true;
    for (uint8_t b : raw) {
      if (hex_nibble(static_cast<char>(b)) < 0) {
        all_hex = false;
        break;
      }
    }
    if (all_hex) {
      decode_hex_bytes(reinterpret_cast<const char*>(raw.data()), 32, out->key, 16);
      memset(out->iv, 0, 16);
    } else {
      memcpy(out->key, raw.data(), 16);
      memcpy(out->iv, raw.data() + 16, 16);
    }
    out->has_key = true;
    return true;
  }
  // Text form: "<32-hex-key>" or "<32-hex-key>:<32-hex-iv>" with optional trailing newline.
  std::string txt(reinterpret_cast<const char*>(raw.data()), raw.size());
  while (!txt.empty() && std::isspace(static_cast<unsigned char>(txt.back()))) txt.pop_back();
  size_t start = 0;
  while (start < txt.size() && std::isspace(static_cast<unsigned char>(txt[start]))) ++start;
  if (txt.size() - start >= 6 && (txt.compare(start, 2, "0x") == 0 || txt.compare(start, 2, "0X") == 0))
    start += 2;
  const char* p = txt.c_str() + start;
  const size_t rem = txt.size() - start;
  if (rem == 32 && decode_hex_bytes(p, 32, out->key, 16)) {
    memset(out->iv, 0, 16);
    out->has_key = true;
    return true;
  }
  if (rem == 65 && (p[32] == ':' || p[32] == ',') && decode_hex_bytes(p, 32, out->key, 16) &&
      decode_hex_bytes(p + 33, 32, out->iv, 16)) {
    out->has_key = true;
    return true;
  }
  return false;
}

// Walks ISO-BMFF / FairPlay SINF boxes looking for an explicit unwrapped 'idfp' key box:
//   [size:be32]['idfp'][16-byte AES-128 key][optional 16-byte IV]
bool parse_sinf_idfp_atom(const uint8_t* p, size_t len, KeyMaterial* out) {
  size_t off = 0;
  while (off + 8 <= len) {
    uint32_t box_sz = aks::crypto::load_be32(p + off);
    if (box_sz < 8 || off + box_sz > len) break;
    const uint8_t* tag = p + off + 4;
    if (memcmp(tag, "idfp", 4) == 0 && (box_sz == 24 || box_sz == 40)) {
      memcpy(out->key, p + off + 8, 16);
      if (box_sz == 40) memcpy(out->iv, p + off + 24, 16);
      else memset(out->iv, 0, 16);
      out->has_key = true;
      return true;
    }
    if (memcmp(tag, "sinf", 4) == 0 || memcmp(tag, "schi", 4) == 0) {
      if (parse_sinf_idfp_atom(p + off + 8, box_sz - 8, out)) return true;
    }
    off += box_sz;
  }
  return false;
}

// Optional .supf clear-page list parser for IDFP / supplementary page skip headers:
// Format 'IDSP' (8-byte header: "IDSP" + be32 count + count * be32 page indices from cryptoff).
void parse_supf_skip_pages(const std::string& sinf_or_key_path, KeyMaterial* out) {
  size_t dot = sinf_or_key_path.rfind('.');
  if (dot == std::string::npos) return;
  std::string supf_path = sinf_or_key_path.substr(0, dot) + ".supf";
  std::vector<uint8_t> raw;
  if (!read_small_file(supf_path.c_str(), &raw, 256 * 1024)) return;
  if (raw.size() >= 8 && memcmp(raw.data(), "IDSP", 4) == 0) {
    uint32_t cnt = aks::crypto::load_be32(raw.data() + 4);
    if (8 + uint64_t{cnt} * 4 <= raw.size()) {
      out->skip_pages.clear();
      out->skip_pages.reserve(cnt);
      for (uint32_t i = 0; i < cnt; ++i) {
        out->skip_pages.push_back(aks::crypto::load_be32(raw.data() + 8 + i * 4));
      }
      std::sort(out->skip_pages.begin(), out->skip_pages.end());
    }
  }
}

void collect_candidate_sc_dirs(const std::string& host_bin_path, std::vector<std::string>* dirs,
                               std::string* bin_name) {
  size_t slash = host_bin_path.rfind('/');
  if (slash == std::string::npos) return;
  *bin_name = host_bin_path.substr(slash + 1);
  std::string cur = host_bin_path.substr(0, slash);
  // 1. Direct sibling SC_Info/ next to the binary itself (e.g. Foo.app/SC_Info or Bar.framework/SC_Info)
  dirs->push_back(cur + "/SC_Info");
  // 2. Walk up enclosing bundle directories (.framework, .appex, .app) up to 6 levels.
  for (int depth = 0; depth < 6; ++depth) {
    size_t p = cur.rfind('/');
    if (p == std::string::npos || p == 0) break;
    std::string base = cur.substr(p + 1);
    if (base.size() > 4 &&
        (base.compare(base.size() - 4, 4, ".app") == 0 ||
         (base.size() > 6 && base.compare(base.size() - 6, 6, ".appex") == 0) ||
         (base.size() > 10 && base.compare(base.size() - 10, 10, ".framework") == 0))) {
      std::string cand = cur + "/SC_Info";
      if (std::find(dirs->begin(), dirs->end(), cand) == dirs->end()) dirs->push_back(cand);
    }
    cur.resize(p);
  }
}

bool lookup_shared_key_by_path(const char* guest_path, KeyMaterial* out) {
  if (!g_keybag || !guest_path || !guest_path[0]) return false;
  shm::Hold hold(g_keybag->lock);
  for (const auto& e : g_keybag->entries) {
    if (e.used && e.guest_path[0] && strcmp(e.guest_path, guest_path) == 0) {
      memcpy(out->key, e.key, 16);
      memcpy(out->iv, e.iv, 16);
      out->has_key = true;
      return true;
    }
  }
  return false;
}

bool lookup_shared_key_by_sinf(const uint8_t sinf_sha256[32], KeyMaterial* out) {
  if (!g_keybag) return false;
  shm::Hold hold(g_keybag->lock);
  for (const auto& e : g_keybag->entries) {
    if (e.used && e.has_sinf_hash && memcmp(e.sinf_sha256, sinf_sha256, 32) == 0) {
      memcpy(out->key, e.key, 16);
      memcpy(out->iv, e.iv, 16);
      out->has_key = true;
      return true;
    }
  }
  return false;
}

bool lookup_db_key_file(const char* name, KeyMaterial* out) {
  char gpath[path::kMax], hpath[path::kMax];
  snprintf(gpath, sizeof gpath, "/private/var/db/idroid/fairplay-keys/%s.key", name);
  if (path::resolve(gpath, true, hpath) != 0) return false;
  std::vector<uint8_t> raw;
  return read_small_file(hpath, &raw, 4096) && parse_key_blob(raw, out);
}

bool parse_slice_encryption(int fd, uint64_t slice_off, uint64_t slice_size,
                            ExecFileEncryption* out) {
  if (slice_size < macho::kHeaderSize) return false;
  uint8_t hdr_bytes[macho::kHeaderSize];
  if (!pread_exact(fd, hdr_bytes, sizeof hdr_bytes, slice_off)) return false;
  const macho::Header hdr = macho::parse_header(hdr_bytes);
  if (hdr.magic != macho::kMagic64 || hdr.cputype != macho::kCpuTypeArm64) return false;
  if (!macho::commands_in_file(hdr.sizeofcmds, slice_size) || hdr.sizeofcmds > (512 * 1024))
    return false;
  std::vector<uint8_t> cmds(hdr.sizeofcmds);
  if (!pread_exact(fd, cmds.data(), hdr.sizeofcmds, slice_off + macho::kHeaderSize)) return false;
  out->slice_off = slice_off;
  out->slice_size = slice_size;
  out->cryptoff = 0;
  out->cryptsize = 0;
  out->cryptid = 0;
  for (uint32_t i = 0, off = 0; i < hdr.ncmds; ++i) {
    uint32_t cmd = 0;
    uint32_t sz = macho::command_at(cmds.data(), hdr.sizeofcmds, off, &cmd);
    if (!sz) return false;
    if ((cmd == macho::kEncryptionInfo && sz >= 20) ||
        (cmd == macho::kEncryptionInfo64 && sz >= 24)) {
      memcpy(&out->cryptoff, cmds.data() + off + 8, 4);
      memcpy(&out->cryptsize, cmds.data() + off + 12, 4);
      memcpy(&out->cryptid, cmds.data() + off + 16, 4);
      return true;
    }
    off += sz;
  }
  return true;
}

}  // namespace

void init() {
  if (!g_keybag) g_keybag = shm::make<SharedKeybag>();
}

bool aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16], const uint8_t* in,
                        uint8_t* out, size_t len) {
  if (!key || !iv || (!in && len) || (!out && len) || (len & 15u) != 0) return false;
  if (len == 0) return true;
  uint8_t rk[176];
  aes128_expand_enc_key(key, rk);

#if defined(__aarch64__) && defined(__ARM_FEATURE_CRYPTO)
  uint8x16_t drk[11];
  drk[0] = vld1q_u8(rk + 160);
  for (int r = 1; r < 10; ++r) drk[r] = vaesimcq_u8(vld1q_u8(rk + (10 - r) * 16));
  drk[10] = vld1q_u8(rk);

  uint8x16_t prev = vld1q_u8(iv);
  for (size_t off = 0; off < len; off += 16) {
    uint8x16_t ct = vld1q_u8(in + off);
    uint8x16_t b = ct;
    for (int r = 0; r < 9; ++r) b = vaesimcq_u8(vaesdq_u8(b, drk[r]));
    b = vaesdq_u8(b, drk[9]);
    b = veorq_u8(b, drk[10]);
    b = veorq_u8(b, prev);
    prev = ct;
    vst1q_u8(out + off, b);
  }
#else
  uint8_t prev[16];
  memcpy(prev, iv, 16);
  for (size_t off = 0; off < len; off += 16) {
    uint8_t ct[16], pt[16];
    memcpy(ct, in + off, 16);
    aes128_decrypt_block_sw(rk, ct, pt);
    for (int i = 0; i < 16; ++i) out[off + i] = static_cast<uint8_t>(pt[i] ^ prev[i]);
    memcpy(prev, ct, 16);
  }
#endif
  aks::crypto::secure_zero(rk, sizeof rk);
  return true;
}

bool selftest() {
  // NIST SP 800-38A F.2.2 CBC-AES128.Decrypt (2 blocks)
  static constexpr uint8_t kKey[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                       0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
  static constexpr uint8_t kIv[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                      0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
  static constexpr uint8_t kCt[32] = {
      0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d,
      0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee, 0x95, 0xdb, 0x11, 0x3a, 0x91, 0x76, 0x78, 0xb2};
  static constexpr uint8_t kPt[32] = {
      0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
      0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51};
  uint8_t buf[32];
  memcpy(buf, kCt, sizeof buf);
  return aes128_cbc_decrypt(kKey, kIv, buf, buf, sizeof buf) && memcmp(buf, kPt, sizeof buf) == 0;
}

void register_key(const uint8_t sinf_sha256[32], const uint8_t key[16],
                  const uint8_t* iv_or_null, const char* guest_path) {
  if (!g_keybag || !key) return;
  shm::Hold hold(g_keybag->lock);
  int slot = -1;
  for (size_t i = 0; i < kMaxKeybagEntries; ++i) {
    auto& e = g_keybag->entries[i];
    if (e.used) {
      if (sinf_sha256 && e.has_sinf_hash && memcmp(e.sinf_sha256, sinf_sha256, 32) == 0) {
        slot = static_cast<int>(i);
        break;
      }
      if (guest_path && guest_path[0] && e.guest_path[0] && strcmp(e.guest_path, guest_path) == 0) {
        slot = static_cast<int>(i);
        break;
      }
    } else if (slot < 0) {
      slot = static_cast<int>(i);
    }
  }
  if (slot < 0) {
    slot = static_cast<int>(g_keybag->next_evict % kMaxKeybagEntries);
    ++g_keybag->next_evict;
  }
  auto& dst = g_keybag->entries[slot];
  dst.used = true;
  dst.has_sinf_hash = sinf_sha256 != nullptr;
  if (sinf_sha256) memcpy(dst.sinf_sha256, sinf_sha256, 32);
  else memset(dst.sinf_sha256, 0, 32);
  memcpy(dst.key, key, 16);
  if (iv_or_null) memcpy(dst.iv, iv_or_null, 16);
  else memset(dst.iv, 0, 16);
  if (guest_path && guest_path[0]) snprintf(dst.guest_path, sizeof dst.guest_path, "%s", guest_path);
  else dst.guest_path[0] = '\0';
}

bool resolve_key(const char* guest_path, const char* host_path, KeyMaterial* out,
                 char* sinf_used, size_t sinf_cap) {
  if (!out || !host_path || !host_path[0]) return false;
  *out = {};
  if (sinf_used && sinf_cap) sinf_used[0] = '\0';

  if (lookup_shared_key_by_path(guest_path, out)) return true;

  std::vector<std::string> sc_dirs;
  std::string bin_name;
  collect_candidate_sc_dirs(host_path, &sc_dirs, &bin_name);

  // 1. Check SC_Info/<bin_name>.key or any single/fallback *.key in candidate SC_Info dirs.
  for (const auto& dir : sc_dirs) {
    std::string exact_key = dir + "/" + bin_name + ".key";
    std::vector<uint8_t> raw;
    if (read_small_file(exact_key.c_str(), &raw, 4096) && parse_key_blob(raw, out)) {
      parse_supf_skip_pages(exact_key, out);
      if (sinf_used && sinf_cap) snprintf(sinf_used, sinf_cap, "%s", exact_key.c_str());
      return true;
    }
  }
  if (!bin_name.empty() && lookup_db_key_file(bin_name.c_str(), out)) return true;

  // 2. Locate SC_Info/<bin_name>.sinf (or enclosing bundle SC_Info/*.sinf) and check:
  //    a) shared keybag by SINF SHA-256;
  //    b) /private/var/db/idroid/fairplay-keys/<sinf-sha256>.key;
  //    c) unwrapped 'idfp' atom inside .sinf;
  //    d) sibling *.key inside the enclosing .app/SC_Info/ (shared bundle key).
  std::vector<std::string> sinf_candidates;
  for (const auto& dir : sc_dirs) {
    std::string exact_sinf = dir + "/" + bin_name + ".sinf";
    struct stat st{};
    if (stat(exact_sinf.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
      sinf_candidates.push_back(exact_sinf);
    }
    DIR* d = opendir(dir.c_str());
    if (!d) continue;
    while (dirent* e = readdir(d)) {
      size_t l = strlen(e->d_name);
      if (l > 5 && strcmp(e->d_name + l - 5, ".sinf") == 0) {
        std::string p = dir + "/" + e->d_name;
        if (std::find(sinf_candidates.begin(), sinf_candidates.end(), p) == sinf_candidates.end())
          sinf_candidates.push_back(p);
      } else if (l > 4 && strcmp(e->d_name + l - 4, ".key") == 0) {
        std::string kp = dir + "/" + e->d_name;
        std::vector<uint8_t> kraw;
        if (read_small_file(kp.c_str(), &kraw, 4096) && parse_key_blob(kraw, out)) {
          parse_supf_skip_pages(kp, out);
          if (sinf_used && sinf_cap) snprintf(sinf_used, sinf_cap, "%s", kp.c_str());
          closedir(d);
          return true;
        }
      }
    }
    closedir(d);
  }

  for (const auto& sp : sinf_candidates) {
    if (sinf_used && sinf_cap && !sinf_used[0]) snprintf(sinf_used, sinf_cap, "%s", sp.c_str());
    std::vector<uint8_t> sbytes;
    if (!read_small_file(sp.c_str(), &sbytes, 256 * 1024)) continue;
    uint8_t digest[32];
    aks::crypto::sha256(sbytes.data(), sbytes.size(), digest);
    if (lookup_shared_key_by_sinf(digest, out)) {
      parse_supf_skip_pages(sp, out);
      if (sinf_used && sinf_cap) snprintf(sinf_used, sinf_cap, "%s", sp.c_str());
      return true;
    }
    char hex_hash[65];
    static constexpr char kHex[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
      hex_hash[i * 2] = kHex[digest[i] >> 4];
      hex_hash[i * 2 + 1] = kHex[digest[i] & 0xf];
    }
    hex_hash[64] = '\0';
    if (lookup_db_key_file(hex_hash, out)) {
      parse_supf_skip_pages(sp, out);
      if (sinf_used && sinf_cap) snprintf(sinf_used, sinf_cap, "%s", sp.c_str());
      return true;
    }
    if (parse_sinf_idfp_atom(sbytes.data(), sbytes.size(), out)) {
      parse_supf_skip_pages(sp, out);
      if (sinf_used && sinf_cap) snprintf(sinf_used, sinf_cap, "%s", sp.c_str());
      return true;
    }
  }
  return false;
}

bool decrypt_slice_range(const KeyMaterial& km, uint8_t* buf, uint64_t slice_rel_off,
                         uint64_t len, uint32_t cryptoff, uint32_t cryptsize) {
  if (!km.has_key || !buf) return false;
  if (len == 0 || cryptsize == 0) return true;
  const uint64_t enc_lo = cryptoff;
  const uint64_t enc_hi = uint64_t{cryptoff} + cryptsize;
  const uint64_t req_lo = slice_rel_off;
  const uint64_t req_hi = slice_rel_off + len;
  if (req_hi <= enc_lo || req_lo >= enc_hi) return true;

  const uint64_t ov_lo = std::max(req_lo, enc_lo);
  const uint64_t ov_hi = std::min(req_hi, enc_hi);
  // FairPlay encrypts in independent 4096-byte pages starting at cryptoff.
  if (((ov_lo - enc_lo) & (kCryptoPageSize - 1)) != 0 ||
      ((ov_hi - ov_lo) & (kCryptoPageSize - 1)) != 0) {
    return false;
  }
  const uint64_t pages = (ov_hi - ov_lo) / kCryptoPageSize;
  const uint32_t first_page_idx = static_cast<uint32_t>((ov_lo - enc_lo) / kCryptoPageSize);
  for (uint64_t p = 0; p < pages; ++p) {
    const uint32_t page_idx = first_page_idx + static_cast<uint32_t>(p);
    if (!km.skip_pages.empty() &&
        std::binary_search(km.skip_pages.begin(), km.skip_pages.end(), page_idx)) {
      continue;
    }
    uint8_t* page_ptr = buf + (ov_lo - req_lo) + p * kCryptoPageSize;
    if (!aes128_cbc_decrypt(km.key, km.iv, page_ptr, page_ptr, kCryptoPageSize)) return false;
  }
  return true;
}

bool inspect_fd_encryption(int fd, uint64_t file_size, uint64_t map_file_off,
                           ExecFileEncryption* out) {
  if (!out || fd < 0 || file_size < macho::kHeaderSize) return false;
  *out = {};
  uint8_t magic_buf[8] = {};
  if (!pread_exact(fd, magic_buf, sizeof magic_buf, 0)) return false;
  uint32_t magic_le = 0;
  memcpy(&magic_le, magic_buf, 4);
  if (magic_le == macho::kMagic64) {
    return parse_slice_encryption(fd, 0, file_size, out);
  }
  const uint32_t magic_be = aks::crypto::load_be32(magic_buf);
  if (magic_be == 0xCAFEBABEu) {
    const uint32_t nfat = aks::crypto::load_be32(magic_buf + 4);
    if (nfat == 0 || nfat > 64 || 8 + uint64_t{nfat} * 20 > file_size) return false;
    uint8_t archs[64 * 20];
    if (!pread_exact(fd, archs, nfat * 20, 8)) return false;
    int best = -1;
    for (uint32_t i = 0; i < nfat; ++i) {
      const uint8_t* a = archs + i * 20;
      const uint32_t cputype = aks::crypto::load_be32(a + 0);
      const uint32_t offset = aks::crypto::load_be32(a + 8);
      const uint32_t size = aks::crypto::load_be32(a + 12);
      if (cputype != macho::kCpuTypeArm64 || uint64_t{offset} + size > file_size) continue;
      if (map_file_off >= offset && map_file_off < uint64_t{offset} + size) {
        best = static_cast<int>(i);
        break;
      }
      if (best < 0) best = static_cast<int>(i);
    }
    if (best < 0) return false;
    const uint8_t* a = archs + best * 20;
    return parse_slice_encryption(fd, aks::crypto::load_be32(a + 8),
                                  aks::crypto::load_be32(a + 12), out);
  }
  // Fallback: dyld may pass an offset directly pointing at a slice header.
  if (map_file_off > 0 && map_file_off + macho::kHeaderSize <= file_size) {
    return parse_slice_encryption(fd, map_file_off, file_size - map_file_off, out);
  }
  return false;
}

void record_exec_mmap(uint64_t addr, uint64_t len, uint64_t map_file_off,
                      const ExecFileEncryption& enc, const char* guest_path,
                      const char* host_path) {
  if (!len) return;
  SpinHold hold(g_mmap_lock);
  // Remove any stale overlapping entries first.
  const uint64_t hi = addr + len;
  size_t w = 0;
  for (size_t i = 0; i < g_exec_mmap_count; ++i) {
    const auto& r = g_exec_mmaps[i];
    if (r.addr + r.len <= addr || r.addr >= hi) {
      if (w != i) g_exec_mmaps[w] = r;
      ++w;
    }
  }
  g_exec_mmap_count = w;
  if (g_exec_mmap_count >= kMaxExecMmaps) {
    memmove(&g_exec_mmaps[0], &g_exec_mmaps[1], (kMaxExecMmaps - 1) * sizeof(ExecMmapRecord));
    g_exec_mmap_count = kMaxExecMmaps - 1;
  }
  auto& dst = g_exec_mmaps[g_exec_mmap_count++];
  dst = {};
  dst.addr = addr;
  dst.len = len;
  dst.map_file_off = map_file_off;
  dst.slice_off = enc.slice_off;
  dst.cryptoff = enc.cryptoff;
  dst.cryptsize = enc.cryptsize;
  dst.cryptid = enc.cryptid;
  dst.decrypted = false;
  if (guest_path) snprintf(dst.guest_path, sizeof dst.guest_path, "%s", guest_path);
  if (host_path) snprintf(dst.host_path, sizeof dst.host_path, "%s", host_path);
}

void unmap_exec_range(uint64_t addr, uint64_t len) {
  if (!len) return;
  SpinHold hold(g_mmap_lock);
  const uint64_t hi = addr + len;
  size_t w = 0;
  for (size_t i = 0; i < g_exec_mmap_count; ++i) {
    const auto& r = g_exec_mmaps[i];
    if (r.addr + r.len <= addr || r.addr >= hi) {
      if (w != i) g_exec_mmaps[w] = r;
      ++w;
    }
  }
  g_exec_mmap_count = w;
}

void clear_exec_mmaps() {
  SpinHold hold(g_mmap_lock);
  g_exec_mmap_count = 0;
}

bool lookup_exec_mmap(uint64_t addr, uint64_t len, ExecMmapRecord* out) {
  if (!out || !len) return false;
  SpinHold hold(g_mmap_lock);
  const uint64_t hi = addr + len;
  for (size_t i = g_exec_mmap_count; i > 0; --i) {
    const auto& r = g_exec_mmaps[i - 1];
    if (addr >= r.addr && hi <= r.addr + r.len) {
      *out = r;
      return true;
    }
  }
  return false;
}

void mark_exec_decrypted(uint64_t addr, uint64_t len) {
  if (!len) return;
  SpinHold hold(g_mmap_lock);
  const uint64_t hi = addr + len;
  for (size_t i = 0; i < g_exec_mmap_count; ++i) {
    auto& r = g_exec_mmaps[i];
    if (addr >= r.addr && hi <= r.addr + r.len) r.decrypted = true;
  }
}

int32_t iokit_call(uint32_t conn_type, uint32_t selector, const uint64_t* scalar_in,
                   size_t scalar_in_cnt, const uint8_t* struct_in, size_t struct_in_len,
                   uint64_t* scalar_out, size_t scalar_out_cnt, uint8_t* struct_out,
                   uint32_t* struct_out_len) {
  ILOG(kMissing,
       "FairPlayIOKit type %u selector %u (scalar_in %zu, struct_in %zu, scalar_out %zu, struct_out %u)",
       conn_type, selector, scalar_in_cnt, struct_in_len, scalar_out_cnt,
       struct_out_len ? *struct_out_len : 0u);
  // Support custom IDFP key-registration packets sent via FairPlayIOKitUserClient:
  //   ['IDFP'][sinf_sha256:32][aes128_key:16][iv:16] (68 bytes)
  if (struct_in && struct_in_len >= 68 && memcmp(struct_in, "IDFP", 4) == 0) {
    register_key(struct_in + 4, struct_in + 36, struct_in + 52, nullptr);
  }
  for (size_t i = 0; i < scalar_out_cnt; ++i) scalar_out[i] = 0;
  if (struct_out && struct_out_len && *struct_out_len > 0) {
    memset(struct_out, 0, *struct_out_len);
  }
  return 0;  // kIOReturnSuccess
}

}  // namespace idroid::fairplay
