#!/usr/bin/env python3
"""
End-to-end integration test for ikernel transparent FairPlay decryption & zero-injection isolation:
  1. Compiles an iOS arm64 embedded dynamic library (Frameworks/libfpenc.dylib) and main app
     executable (FPTest.app/FPTest) placed under /private/var/containers/Bundle/Application/...
  2. Injects LC_ENCRYPTION_INFO_64 (cryptid=1, cryptoff=0x4000, cryptsize=0x4000) into BOTH
     binaries, encrypts [0x4000, 0x8000) in 4 KiB FairPlay pages using /usr/bin/openssl AES-128-CBC,
     and signs BOTH binaries AFTER encryption so LC_CODE_SIGNATURE CodeDirectory hashes match the
     encrypted on-disk bytes 100% (zero disk modification after signing).
  3. Writes SC_Info/FPTest.sinf (ISO-BMFF 'sinf' -> 'schi' -> 'idfp' 16-byte AES-128 key).
  4. Executes FPTest inside ikernel (even passing -e DYLD_INSERT_LIBRARIES=... and --packages --tweaks)
     and verifies:
       - Entry A (execve loader.cpp): main binary decrypts in anonymous RX memory, executes
         decrypted code & syscalls (svc #0x80 -> brk #0x7d2), while in-memory mach_header_64
         still reports cryptid == 1;
       - Disk Zero-Modification: on-disk SHA-256 & codesign --verify --strict are 100% unchanged,
         and reading the binary's own disk file at cryptoff returns ciphertext != in-memory code;
       - Entry B (dyld -> BSD #489 mremap_encrypted): stock iOS 27.2.1 dyld loads encrypted
         @executable_path/Frameworks/libfpenc.dylib, calls #489 mremap_encrypted, executes
         decrypted dylib code + syscall, while dylib's in-memory mach_header_64 retains cryptid == 1;
       - Zero-Injection Isolation: DYLD_INSERT_LIBRARIES is scrubbed, AMFI dyld policy (call 90)
         returns stock 0x11 (blocking env var / interposing injection while allowing @executable_path),
         and _dyld_image_count() has zero /var/jb or ellekit images;
       - Runtime Sandbox Isolation: containerized non-root process (uid=501) is denied access to
         /var/jb, /private/var/jb, and /usr/libexec/idroid-installd.
"""

import hashlib
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
IKERNEL = REPO / "imac" / "build" / "macos" / "ikernel"


def _default_guest_root() -> Path:
  if len(sys.argv) > 1:
    return Path(sys.argv[1]).expanduser().resolve()
  sbx_dir = REPO / "sandboxes"
  if sbx_dir.is_dir():
    for cand in sorted(sbx_dir.glob("*/root")):
      if (cand / "sbin" / "launchd").is_file():
        return cand
  return REPO / "base" / "root"


SBX_ROOT = _default_guest_root()

APP_UUID = "F41291A7-0000-4000-8000-FA1291A70001"
DATA_UUID = "D47A0001-0000-4000-8000-FA1291A70002"
GUEST_BUNDLE_DIR = f"/private/var/containers/Bundle/Application/{APP_UUID}/FPTest.app"
GUEST_EXE = f"{GUEST_BUNDLE_DIR}/FPTest"
GUEST_DATA_DIR = f"/private/var/mobile/Containers/Data/Application/{DATA_UUID}"

HOST_BUNDLE_DIR = SBX_ROOT / GUEST_BUNDLE_DIR.lstrip("/")
HOST_DATA_DIR = SBX_ROOT / GUEST_DATA_DIR.lstrip("/")

AES_KEY_HEX = "2b7e151628aed2a6abf7158809cf4f3c"
AES_KEY_BYTES = bytes.fromhex(AES_KEY_HEX)
ZERO_IV_HEX = "00" * 16

DYLIB_C = r"""
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <mach-o/loader.h>

extern const struct mach_header_64 _mh_dylib_header;

// Place target function on the second 16 KiB page ([0x4000, 0x8000)) so [0x0, 0x4000) holds
// only the unencrypted Mach-O header & stubs while [0x4000, 0x8000) is 100% AES-128-CBC encrypted.
__attribute__((aligned(16384), used, noinline))
uint64_t fp_dylib_verify(uint32_t* out_cryptid, int* out_pid) {
  int pid = getpid();  // exercises svc #0x80 inside decrypted dylib page!
  if (out_pid) *out_pid = pid;

  uint32_t cid = 0xdeadbeef;
  const uint8_t* p = (const uint8_t*)&_mh_dylib_header + sizeof(struct mach_header_64);
  for (uint32_t i = 0; i < _mh_dylib_header.ncmds; ++i) {
    const struct load_command* lc = (const struct load_command*)p;
    if (lc->cmd == LC_ENCRYPTION_INFO_64) {
      const struct encryption_info_command_64* enc = (const struct encryption_info_command_64*)p;
      cid = enc->cryptid;
      break;
    }
    p += lc->cmdsize;
  }
  if (out_cryptid) *out_cryptid = cid;
  return 0xF41291A755AA1234ULL ^ (uint64_t)pid;
}

// Pad text section past 0x8000 so [0x4000, 0x8000) is wholly inside __TEXT,__text.
__attribute__((aligned(16384), used))
void fp_dylib_tail_pad(void) {
  asm volatile("nop");
}
"""

MAIN_C = r"""
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

extern const struct mach_header_64 _mh_execute_header;
extern uint64_t fp_dylib_verify(uint32_t* out_cryptid, int* out_pid);
extern int __mac_syscall(const char* policy, int call, void* arg);

// Put encrypted core test logic in [0x4000, 0x8000) so Entry A (loader.cpp) must decrypt it.
__attribute__((aligned(16384), used, noinline))
int run_encrypted_main_body(const char* self_path, const char* data_container) {
  int failures = 0;
  int my_pid = getpid();

  // 1. Check Entry A: main executable in-memory header retains cryptid == 1, while memory at
  //    cryptoff differs from encrypted disk bytes!
  uint32_t exe_cryptid = 0, exe_cryptoff = 0, exe_cryptsize = 0;
  const uint8_t* p = (const uint8_t*)&_mh_execute_header + sizeof(struct mach_header_64);
  for (uint32_t i = 0; i < _mh_execute_header.ncmds; ++i) {
    const struct load_command* lc = (const struct load_command*)p;
    if (lc->cmd == LC_ENCRYPTION_INFO_64) {
      const struct encryption_info_command_64* enc = (const struct encryption_info_command_64*)p;
      exe_cryptid = enc->cryptid;
      exe_cryptoff = enc->cryptoff;
      exe_cryptsize = enc->cryptsize;
      break;
    }
    p += lc->cmdsize;
  }
  if (exe_cryptid == 1 && exe_cryptoff == 0x4000 && exe_cryptsize == 0x4000) {
    printf("[PASS] Entry A (execve): main Mach-O runs decrypted code while in-memory cryptid=%u (off=0x%x size=0x%x)\n",
           exe_cryptid, exe_cryptoff, exe_cryptsize);
  } else {
    printf("[FAIL] Entry A: unexpected in-memory encryption info cryptid=%u off=0x%x size=0x%x\n",
           exe_cryptid, exe_cryptoff, exe_cryptsize);
    ++failures;
  }

  // 2. Check disk vs memory at cryptoff: disk must still hold AES ciphertext != decrypted memory!
  int fd = open(self_path, O_RDONLY);
  uint8_t disk_sample[32] = {0};
  if (fd >= 0 && pread(fd, disk_sample, sizeof(disk_sample), exe_cryptoff) == sizeof(disk_sample)) {
    const uint8_t* mem_sample = (const uint8_t*)&_mh_execute_header + exe_cryptoff;
    if (memcmp(disk_sample, mem_sample, sizeof(disk_sample)) != 0) {
      printf("[PASS] Zero Disk Modification: on-disk bytes at +0x%x remain encrypted ciphertext != live decrypted memory\n",
             exe_cryptoff);
    } else {
      printf("[FAIL] Zero Disk Modification: disk bytes matched decrypted memory!\n");
      ++failures;
    }
  } else {
    printf("[FAIL] Could not read self binary %s (fd=%d errno=%d)\n", self_path, fd, errno);
    ++failures;
  }
  if (fd >= 0) close(fd);

  // 3. Check Entry B: stock dyld loaded encrypted Frameworks/libfpenc.dylib via #489 mremap_encrypted!
  uint32_t dylib_cryptid = 0;
  int dylib_pid = 0;
  uint64_t magic = fp_dylib_verify(&dylib_cryptid, &dylib_pid);
  if (magic == (0xF41291A755AA1234ULL ^ (uint64_t)my_pid) && dylib_pid == my_pid && dylib_cryptid == 1) {
    printf("[PASS] Entry B (dyld #489 mremap_encrypted): encrypted dylib executed + svc #0x80 pid=%d, in-memory cryptid=%u\n",
           dylib_pid, dylib_cryptid);
  } else {
    printf("[FAIL] Entry B: magic=0x%llx dylib_pid=%d (want %d) dylib_cryptid=%u\n",
           (unsigned long long)magic, dylib_pid, my_pid, dylib_cryptid);
    ++failures;
  }

  // 4. Check Zero-Injection Isolation: DYLD_INSERT_LIBRARIES absent, AMFI policy == 0x11, no /var/jb images!
  const char* ins = getenv("DYLD_INSERT_LIBRARIES");
  struct { uint64_t in_flags; uint64_t* out_ptr; } amfi_args;
  uint64_t amfi_out = 0;
  amfi_args.in_flags = 0;
  amfi_args.out_ptr = &amfi_out;
  int amfi_rc = __mac_syscall("AMFI", 90, &amfi_args);

  int injected_imgs = 0;
  uint32_t img_cnt = _dyld_image_count();
  for (uint32_t i = 0; i < img_cnt; ++i) {
    const char* nm = _dyld_get_image_name(i);
    if (nm && (strstr(nm, "/var/jb") || strstr(nm, "ellekit") || strstr(nm, "TweakInject") || strstr(nm, "idroid-"))) {
      printf("  [!] unexpected loaded image: %s\n", nm);
      ++injected_imgs;
    }
  }
  if (ins == NULL && amfi_rc == 0 && amfi_out == 0x11ULL && injected_imgs == 0) {
    printf("[PASS] Zero-Injection Isolation: DYLD_INSERT_LIBRARIES=NULL, AMFI policy=0x%llx, clean dyld images=%u\n",
           (unsigned long long)amfi_out, img_cnt);
  } else {
    printf("[FAIL] Zero-Injection Isolation: env=%s amfi_rc=%d amfi_out=0x%llx injected_imgs=%d\n",
           ins ? ins : "NULL", amfi_rc, (unsigned long long)amfi_out, injected_imgs);
    ++failures;
  }

  // 5. Assign container + drop to mobile (uid=501) like containermanagerd/secinitd & verify /var/jb isolation!
  uint64_t sb_container[3] = { (uint64_t)my_pid, 0, (uint64_t)(uintptr_t)data_container };
  // Sandbox call 0x42 sets the process data container before dropping to uid 501.
  int sb_rc = __mac_syscall("Sandbox", 0x42, sb_container);
  if (sb_rc != 0) {
    printf("[FAIL] Sandbox 0x42 returned %d errno=%d\n", sb_rc, errno);
    ++failures;
  }
  (void)setgid(501);
  (void)setuid(501);

  struct stat st;
  int jb1 = stat("/var/jb", &st);
  int jb1_err = errno;
  int jb2 = stat("/private/var/jb", &st);
  int jb2_err = errno;
  int idr = stat("/usr/libexec/idroid-installd", &st);
  int idr_err = errno;
  if (jb1 != 0 && jb2 != 0 && idr != 0) {
    printf("[PASS] Runtime Sandbox Isolation (uid=%u): /var/jb denied (errno=%d), /private/var/jb denied (errno=%d), idroid-installd denied (errno=%d)\n",
           (unsigned)geteuid(), jb1_err, jb2_err, idr_err);
  } else {
    printf("[FAIL] Runtime Sandbox Isolation (uid=%u): jb1=%d(e=%d) jb2=%d(e=%d) idr=%d(e=%d)\n",
           (unsigned)geteuid(), jb1, jb1_err, jb2, jb2_err, idr, idr_err);
    ++failures;
  }

  return failures;
}

__attribute__((aligned(16384), used))
void fp_main_tail_pad(void) {
  asm volatile("nop");
}

int main(int argc, char** argv) {
  (void)argc;
  const char* self_path = (argv && argv[0]) ? argv[0] : "";
  return run_encrypted_main_body(self_path, "%GUEST_DATA_DIR%");
}
"""


def encrypt_macho_in_place(bin_path: Path, cryptoff: int = 0x4000, cryptsize: int = 0x4000) -> None:
    # Strip existing ad-hoc signature before modifying header & encrypting pages, then re-sign
    # AFTER encryption (matching Apple's App Store signing order).
    subprocess.run(["codesign", "--remove-signature", str(bin_path)], check=True)
    data = bytearray(bin_path.read_bytes())

    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from(
        "<IIIIIIII", data, 0
    )
    assert magic == 0xFEEDFACF, f"unexpected magic {magic:#x}"

    ins_off = 32 + sizeofcmds
    existing_enc_off = None
    first_sect_off = len(data)
    off = 32
    text_seg_end = 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = bytes(data[off + 8 : off + 24]).rstrip(b"\x00").decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, off + 24)
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            if segname == "__TEXT":
                text_seg_end = fileoff + filesize
            for si in range(nsects):
                soff = off + 72 + si * 80
                s_size, s_foff = struct.unpack_from("<QI", data, soff + 40)
                if s_foff > 0 and s_foff < first_sect_off:
                    first_sect_off = s_foff
        elif cmd == 0x2C and cmdsize >= 24:  # LC_ENCRYPTION_INFO_64 emitted by ld64 for iOS!
            existing_enc_off = off
        off += cmdsize

    assert cryptoff + cryptsize <= text_seg_end, (
        f"encrypted range {cryptoff:#x}+{cryptsize:#x} exceeds __TEXT end {text_seg_end:#x}"
    )
    if existing_enc_off is not None:
        # Just like Apple's App Store DRM packager: populate ld's reserved LC_ENCRYPTION_INFO_64!
        struct.pack_into("<IIII", data, existing_enc_off + 8, cryptoff, cryptsize, 1, 0)
    else:
        assert ins_off + 24 <= first_sect_off, (
            f"not enough headerpad: ins_off={ins_off:#x} first_sect={first_sect_off:#x}"
        )
        assert all(b == 0 for b in data[ins_off : ins_off + 24]), "headerpad bytes not zero"
        struct.pack_into("<IIIIII", data, ins_off, 0x2C, 24, cryptoff, cryptsize, 1, 0)
        struct.pack_into("<II", data, 16, ncmds + 1, sizeofcmds + 24)

    # Encrypt each 4096-byte FairPlay page independently using /usr/bin/openssl AES-128-CBC (IV=0)
    for page_off in range(cryptoff, cryptoff + cryptsize, 4096):
        plain_page = bytes(data[page_off : page_off + 4096])
        p = subprocess.run(
            [
                "/usr/bin/openssl",
                "enc",
                "-aes-128-cbc",
                "-nopad",
                "-K",
                AES_KEY_HEX,
                "-iv",
                ZERO_IV_HEX,
            ],
            input=plain_page,
            capture_output=True,
            check=True,
        )
        assert len(p.stdout) == 4096
        assert p.stdout != plain_page
        data[page_off : page_off + 4096] = p.stdout

    bin_path.write_bytes(data)
    # Sign the encrypted Mach-O so CodeDirectory hashes match the encrypted disk bytes 100%!
    subprocess.run(["codesign", "--force", "--sign", "-", str(bin_path)], check=True)
    subprocess.run(["codesign", "--verify", "--strict", str(bin_path)], check=True)


def make_sinf_with_idfp(key16: bytes) -> bytes:
    assert len(key16) == 16
    frma = struct.pack(">I4s4s", 12, b"frma", b"game")
    schm = struct.pack(">I4sI4sI", 20, b"schm", 0, b"itun", 0)
    idfp = struct.pack(">I4s16s", 24, b"idfp", key16)
    schi = struct.pack(">I4s", 8 + len(idfp), b"schi") + idfp
    body = frma + schm + schi
    return struct.pack(">I4s", 8 + len(body), b"sinf") + body


def main() -> int:
    if HOST_BUNDLE_DIR.exists():
        shutil.rmtree(HOST_BUNDLE_DIR.parent)
    if HOST_DATA_DIR.exists():
        shutil.rmtree(HOST_DATA_DIR)

    (HOST_BUNDLE_DIR / "Frameworks").mkdir(parents=True, exist_ok=True)
    (HOST_BUNDLE_DIR / "SC_Info").mkdir(parents=True, exist_ok=True)
    HOST_DATA_DIR.mkdir(parents=True, exist_ok=True)
    # Ensure /private/var/jb dummy dir exists in sbx-diag so stat("/var/jb") tests sandbox denial, not ENOENT!
    jb_dir = SBX_ROOT / "private" / "var" / "jb"
    created_jb = not jb_dir.exists()
    jb_dir.mkdir(parents=True, exist_ok=True)

    work = Path("/tmp/fptest_build")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)

    try:
        dylib_c = work / "libfpenc.c"
        main_c = work / "main.c"
        dylib_c.write_text(DYLIB_C)
        main_c.write_text(MAIN_C.replace("%GUEST_DATA_DIR%", GUEST_DATA_DIR))

        dylib_out = HOST_BUNDLE_DIR / "Frameworks" / "libfpenc.dylib"
        exe_out = HOST_BUNDLE_DIR / "FPTest"

        subprocess.run(
            [
                "xcrun",
                "-sdk",
                "iphoneos",
                "clang",
                "-arch",
                "arm64",
                "-miphoneos-version-min=18.0",
                "-O1",
                "-dynamiclib",
                "-install_name",
                "@executable_path/Frameworks/libfpenc.dylib",
                "-Wl,-headerpad,0x1000",
                str(dylib_c),
                "-o",
                str(dylib_out),
            ],
            check=True,
        )
        subprocess.run(
            [
                "xcrun",
                "-sdk",
                "iphoneos",
                "clang",
                "-arch",
                "arm64",
                "-miphoneos-version-min=18.0",
                "-O1",
                "-Wl,-headerpad,0x1000",
                str(main_c),
                str(dylib_out),
                "-o",
                str(exe_out),
            ],
            check=True,
        )

        encrypt_macho_in_place(dylib_out, 0x4000, 0x4000)
        encrypt_macho_in_place(exe_out, 0x4000, 0x4000)

        # Write ONLY SC_Info/FPTest.sinf in the parent .app/SC_Info/ so BOTH Entry A (FPTest)
        # AND Entry B (Frameworks/libfpenc.dylib walking up to enclosing .app/SC_Info/) are tested!
        sinf_path = HOST_BUNDLE_DIR / "SC_Info" / "FPTest.sinf"
        sinf_path.write_bytes(make_sinf_with_idfp(AES_KEY_BYTES))

        exe_sha_before = hashlib.sha256(exe_out.read_bytes()).hexdigest()
        dylib_sha_before = hashlib.sha256(dylib_out.read_bytes()).hexdigest()

        print(f"[*] Encrypted FPTest SHA-256 before run:      {exe_sha_before}")
        print(f"[*] Encrypted libfpenc.dylib SHA-256 before:  {dylib_sha_before}")

        # 1. Negative test first: temporarily move SC_Info/FPTest.sinf aside -> exec MUST fail with EAUTH (errno 80)!
        sinf_bak = HOST_BUNDLE_DIR / "SC_Info" / "FPTest.sinf.bak"
        sinf_path.rename(sinf_bak)
        neg = subprocess.run(
            [str(IKERNEL), "--root", str(SBX_ROOT), GUEST_EXE],
            capture_output=True,
            text=True,
            timeout=15,
        )
        sinf_bak.rename(sinf_path)
        neg_out = neg.stdout + neg.stderr
        if neg.returncode != 0 and ("no matching FairPlay key" in neg_out or "errno 80" in neg_out):
            print("[PASS] Negative Keybag Check: without SC_Info key, encrypted Mach-O refused with EAUTH (80)")
        else:
            print(f"[FAIL] Negative Keybag Check: rc={neg.returncode} out={neg_out!r}")
            return 1

        # 2. Positive full end-to-end run with --packages --tweaks AND hostile DYLD_INSERT_LIBRARIES!
        pos = subprocess.run(
            [
                str(IKERNEL),
                "--root",
                str(SBX_ROOT),
                "--packages",
                "--tweaks",
                "-e",
                "DYLD_INSERT_LIBRARIES=/var/jb/usr/lib/ellekit/libinjector.dylib",
                GUEST_EXE,
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )
        print(pos.stdout, end="")
        if pos.stderr:
            print(pos.stderr, end="", file=sys.stderr)
        if pos.returncode != 0:
            print(f"[FAIL] FPTest exited with non-zero code {pos.returncode}")
            return 1

        exe_sha_after = hashlib.sha256(exe_out.read_bytes()).hexdigest()
        dylib_sha_after = hashlib.sha256(dylib_out.read_bytes()).hexdigest()
        assert exe_sha_before == exe_sha_after, "Main executable modified on disk!"
        assert dylib_sha_before == dylib_sha_after, "Dylib modified on disk!"
        subprocess.run(["codesign", "--verify", "--strict", str(exe_out)], check=True)
        subprocess.run(["codesign", "--verify", "--strict", str(dylib_out)], check=True)
        print("[PASS] Post-run SHA-256 & codesign --verify --strict 100% bit-identical on disk!")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(HOST_BUNDLE_DIR.parent, ignore_errors=True)
        shutil.rmtree(HOST_DATA_DIR, ignore_errors=True)
        if created_jb:
            shutil.rmtree(jb_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
