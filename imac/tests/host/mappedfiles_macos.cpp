// SPDX-License-Identifier: GPL-3.0-or-later

// clang++ -std=c++20 tests/host/mappedfiles_macos.cpp kernel/os_compat_macos.cpp -o mappedfiles_macos
#include <sys/wait.h>

#include <cstdlib>
#include <string>

#include "../../kernel/os_compat.h"

namespace {

// The child holds each set of mappings until the parent finishes inspecting it.
bool sync_byte(int fd, bool send) {
  char byte = 'x';
  ssize_t n;
  do {
    n = send ? write(fd, &byte, 1) : read(fd, &byte, 1);
  } while (n < 0 && errno == EINTR);
  return n == 1;
}

void* map_file(const std::string& path, size_t size, bool shared) {
  int fd = open(path.c_str(), O_RDWR | O_CREAT | O_EXCL, 0600);
  if (fd < 0) return MAP_FAILED;
  void* ptr = MAP_FAILED;
  if (ftruncate(fd, size) == 0)
    ptr = mmap(nullptr, size, shared ? PROT_READ : PROT_READ | PROT_WRITE,
               shared ? MAP_SHARED : MAP_PRIVATE, fd, 0);
  if (close(fd) != 0) return MAP_FAILED;
  return ptr;
}

int child(int fd, const std::string& shared, const std::string& priv) {
  const size_t size = getpagesize();
  void* a = map_file(shared, size, true);
  void* b = map_file(priv, size, false);
  if (a == MAP_FAILED || b == MAP_FAILED) {
    perror("map test files");
    return 1;
  }
  *static_cast<volatile char*>(b) = 42;  // Force a private copy before the scan.
  auto checkpoint = [fd] { return sync_byte(fd, true) && sync_byte(fd, false); };
  if (!checkpoint() || munmap(a, size) != 0) return 1;
  if (!checkpoint() || munmap(b, size) != 0) return 1;
  return checkpoint() ? 0 : 1;
}

bool inspect(pid_t pid, int fd, const std::string& shared, const std::string& priv) {
  struct Files {
    const std::string& shared;
    const std::string& priv;
    bool saw_shared = false;
    bool saw_private = false;
  };
  auto collect = [](const char* path, void* context) {
    auto& files = *static_cast<Files*>(context);
    files.saw_shared |= files.shared == path;
    files.saw_private |= files.priv == path;
    return true;
  };
  for (int stage = 0; stage < 3; ++stage) {
    if (!sync_byte(fd, false)) return false;
    Files files{shared, priv};
    if (!idroid::os::visit_mapped_files(pid, collect, &files) ||
        files.saw_shared != (stage == 0) || files.saw_private != (stage < 2)) {
      fprintf(stderr, "stage %d found shared=%d private=%d\n", stage, files.saw_shared, files.saw_private);
      return false;
    }
    if (stage == 0) {
      int calls = 0;
      auto stop = [](const char*, void* context) {
        ++*static_cast<int*>(context);
        return false;
      };
      if (!idroid::os::visit_mapped_files(pid, stop, &calls) || calls != 1) {
        fprintf(stderr, "early stop made %d callbacks\n", calls);
        return false;
      }
    }
    if (!sync_byte(fd, true)) return false;
  }
  return true;
}

bool run(const std::string& shared, const std::string& priv) {
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) {
    perror("socketpair");
    return false;
  }
  pid_t pid = fork();
  if (pid == 0) {
    close(pair[0]);
    _exit(child(pair[1], shared, priv));
  }
  close(pair[1]);
  if (pid < 0) {
    perror("fork");
    close(pair[0]);
    return false;
  }
  bool ok = inspect(pid, pair[0], shared, priv);
  close(pair[0]);  // EOF releases a waiting child even when inspection failed.
  int status;
  pid_t waited;
  do {
    waited = waitpid(pid, &status, 0);
  } while (waited < 0 && errno == EINTR);
  return ok && waited == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

}  // namespace

int main() {
  char dir[] = "/private/tmp/idroid-mappedfiles.XXXXXX";
  if (signal(SIGPIPE, SIG_IGN) == SIG_ERR || !mkdtemp(dir)) {
    perror("test setup");
    return 1;
  }
  const std::string shm = std::string(dir) + "/.ikernel-shm";
  const std::string shared = shm + "/mem-1", priv = shm + "/mem-2";
  if (mkdir(shm.c_str(), 0700) != 0) {
    perror("mkdir");
    rmdir(dir);
    return 1;
  }
  bool ok = run(shared, priv);
  if (unlink(shared.c_str()) != 0) ok = false;
  if (unlink(priv.c_str()) != 0) ok = false;
  if (rmdir(shm.c_str()) != 0) ok = false;
  if (rmdir(dir) != 0) ok = false;
  puts(ok ? "mappedfiles_macos: PASS" : "mappedfiles_macos: FAIL");
  return ok ? 0 : 1;
}
