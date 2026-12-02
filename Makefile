# SPDX-License-Identifier: Apache-2.0
PYTHON ?= python3
OUT_DIR ?= $(CURDIR)/.build_tmp/out

.PHONY: all host-test userspace hygiene clean

all: host-test

hygiene:
	$(PYTHON) -B scripts/check_repo_hygiene.py --root "$(CURDIR)"

host-test:
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -pthread -Iinclude tests/test_unisu_host_suite.c arkposed/arkposed_runtime.c -o $(CURDIR)/.build_tmp_host_test
	$(CURDIR)/.build_tmp_host_test
	rm -f $(CURDIR)/.build_tmp_host_test

userspace:
	$(PYTHON) -B scripts/build_userspace_and_tests.py --out-dir "$(OUT_DIR)"

clean:
	$(PYTHON) -B -c "import shutil; from pathlib import Path; p=Path('$(CURDIR)/.build_tmp'); p.exists() and shutil.rmtree(p)"
