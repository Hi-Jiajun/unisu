# SPDX-License-Identifier: Apache-2.0
PYTHON ?= python3
OUT_DIR ?= $(CURDIR)/.build_tmp/out

.PHONY: all test host-test hygiene clean

all: hygiene host-test

test: host-test

hygiene:
	$(PYTHON) -B scripts/check_hygiene.py

host-test:
	mkdir -p "$(CURDIR)/.build_tmp/host_test"
	$(CC) -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -shared -fPIC -Wl,-soname,libarkposed_demo_vm.so -Iinclude tests/libarkposed_demo_vm.c -o "$(CURDIR)/.build_tmp/host_test/libarkposed_demo_vm.so"
	$(CC) -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -shared -fPIC -Wl,-soname,libarkposed_demo_runtime.so -Wl,-z,relro,-z,now "-Wl,-rpath,$(CURDIR)/.build_tmp/host_test" -Iinclude tests/libarkposed_demo_runtime.c "$(CURDIR)/.build_tmp/host_test/libarkposed_demo_vm.so" -o "$(CURDIR)/.build_tmp/host_test/libarkposed_demo_runtime.so"
	$(CC) -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -pthread -rdynamic "-Wl,-rpath,$(CURDIR)/.build_tmp/host_test" -Iinclude -Ispawnisk -Imanager-app/entry/src/main/cpp tests/test_omnisu_host_suite.c arkposed/arkposed_runtime.c arkposed/arkposed_dual_track.c userspace/omnisu_stage_erofs.c spawnisk/spawnisk_elf_plt.c spawnisk/spawnisk_arm64_bridge.c spawnisk/spawnisk_loader.c manager-app/entry/src/main/cpp/omnisu_mgr_napi.c -ldl -o "$(CURDIR)/.build_tmp/host_test/test_omnisu_host"
	ARKPOSED_DEMO_VM_SO="$(CURDIR)/.build_tmp/host_test/libarkposed_demo_vm.so" ARKPOSED_DEMO_RT_SO="$(CURDIR)/.build_tmp/host_test/libarkposed_demo_runtime.so" TMPDIR="$(CURDIR)/.build_tmp/host_test" "$(CURDIR)/.build_tmp/host_test/test_omnisu_host"
	$(PYTHON) -B -c "import shutil, sys; from pathlib import Path; b=Path(sys.argv[1]); p=b/'host_test'; p.exists() and shutil.rmtree(p); b.exists() and not any(b.iterdir()) and b.rmdir()" "$(CURDIR)/.build_tmp"

clean:
	$(PYTHON) -B -c "import shutil, sys; from pathlib import Path; p=Path(sys.argv[1]); p.exists() and shutil.rmtree(p)" "$(CURDIR)/.build_tmp"
