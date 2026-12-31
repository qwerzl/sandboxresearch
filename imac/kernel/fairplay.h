// SPDX-License-Identifier: GPL-3.0-or-later

// Transparent FairPlay Mach-O memory-page decryption (XNU vm_map_apple_protected /
// mremap_encrypted) and virtual FairPlayIOKit keybag support.
//
// Keeps encrypted App Store binaries (LC_ENCRYPTION_INFO_64 with cryptid == 1) 100% unmodified
// on disk so Apple CMS signatures and CodeDirectory page hashes verify natively, while
// transparently decrypting 4 KiB pages into private anonymous executable mappings at:
//   1. Main executable / appex execve mapping (kernel/loader.cpp), preserving cryptid == 1 in
//      the mapped mach_header_64 load command table;
//   2. Embedded .framework / .dylib loading via BSD syscall #489 mremap_encrypted (kernel/bsd.cpp).
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace idroid::fairplay {

inline constexpr uint32_t kCryptoPageSize = 4096;

struct KeyMaterial {
  uint8_t key[16] = {};
  uint8_t iv[16] = {};
  bool has_key = false;
  // Optional 4 KiB page indices (0-based from cryptoff) marked unencrypted in SC_Info/*.supf.
  std::vector<uint32_t> skip_pages;
};

struct ExecFileEncryption {
  uint64_t slice_off = 0;
  uint64_t slice_size = 0;
  uint32_t cryptoff = 0;
  uint32_t cryptsize = 0;
  uint32_t cryptid = 0;
};

struct ExecMmapRecord {
  uint64_t addr = 0;
  uint64_t len = 0;
  uint64_t map_file_off = 0;
  uint64_t slice_off = 0;
  uint32_t cryptoff = 0;
  uint32_t cryptsize = 0;
  uint32_t cryptid = 0;
  bool decrypted = false;
  char guest_path[1024] = {};
  char host_path[1024] = {};
};

// Allocates the cross-process shared FairPlay keybag before the first guest fork.
void init();

// AES-128-CBC decryption of `len` bytes (must be a multiple of 16 bytes) in-place or out-of-place.
bool aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16], const uint8_t* in,
                        uint8_t* out, size_t len);

// Runs a NIST SP 800-38A F.2.2 self-test of AES-128-CBC decryption.
bool selftest();

// Registers a 16-byte FairPlay text-decryption key in the shared keybag, indexed by the
// 32-byte SHA-256 digest of its SINF blob (or an optional canonical guest binary path).
void register_key(const uint8_t sinf_sha256[32], const uint8_t key[16],
                  const uint8_t* iv_or_null = nullptr, const char* guest_path = nullptr);

// Resolves the FairPlay decryption key & optional .supf page-skip list for an encrypted Mach-O
// binary at `(guest_path, host_path)` by checking:
//   1. The shared in-kernel FairPlay keybag (matched by guest_path or SINF SHA-256);
//   2. Sandbox keybag files under /private/var/db/idroid/fairplay-keys/;
//   3. Bundle SC_Info/<exec>.key sidecars (binary's own SC_Info/ or enclosing .app/SC_Info/);
//   4. Unwrapped 'idfp' key envelope inside SC_Info/<exec>.sinf (or enclosing .app/SC_Info/*.sinf).
bool resolve_key(const char* guest_path, const char* host_path, KeyMaterial* out,
                 char* sinf_used = nullptr, size_t sinf_cap = 0);

// Decrypts the intersection of `[slice_rel_off, slice_rel_off + len)` with
// `[cryptoff, cryptoff + cryptsize)` in `buf` in-place, operating on independent 4096-byte
// FairPlay crypto pages starting at `cryptoff` and honoring `km.skip_pages`.
bool decrypt_slice_range(const KeyMaterial& km, uint8_t* buf, uint64_t slice_rel_off,
                         uint64_t len, uint32_t cryptoff, uint32_t cryptsize);

// Inspects an open file descriptor (thin arm64/arm64e Mach-O or fat universal binary) to
// discover whether the slice covering `map_file_off` carries LC_ENCRYPTION_INFO[_64].
bool inspect_fd_encryption(int fd, uint64_t file_size, uint64_t map_file_off,
                           ExecFileEncryption* out);

// Per-process tracking of file-backed PROT_EXEC mmaps so BSD #489 mremap_encrypted(addr, len, ...)
// can locate the backing Mach-O slice and SC_Info/ even when macOS maps executable segments into
// anonymous memory to satisfy host SIP.
void record_exec_mmap(uint64_t addr, uint64_t len, uint64_t map_file_off,
                      const ExecFileEncryption& enc, const char* guest_path,
                      const char* host_path);
void unmap_exec_range(uint64_t addr, uint64_t len);
void clear_exec_mmaps();
bool lookup_exec_mmap(uint64_t addr, uint64_t len, ExecMmapRecord* out);
void mark_exec_decrypted(uint64_t addr, uint64_t len);

// Virtual com_apple_driver_FairPlayIOKit user-client dispatch hook called from kernel/iokit.cpp.
int32_t iokit_call(uint32_t conn_type, uint32_t selector, const uint64_t* scalar_in,
                   size_t scalar_in_cnt, const uint8_t* struct_in, size_t struct_in_len,
                   uint64_t* scalar_out, size_t scalar_out_cnt, uint8_t* struct_out,
                   uint32_t* struct_out_len);

}  // namespace idroid::fairplay
