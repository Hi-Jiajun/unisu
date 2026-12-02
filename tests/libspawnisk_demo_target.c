// SPDX-License-Identifier: Apache-2.0
/*
 * libspawnisk_demo_target.c - Demo shared library providing an application
 * computation symbol to verify Spawnisk (dev, ino) ELF relocation binding.
 */

__attribute__((visibility("default"), noinline))
int demo_app_compute_score(int base_val)
{
    return base_val + 10;
}
