/* SPDX-License-Identifier: Apache-2.0 */
#ifndef UNISU_PUB_PHASE2_OPS_H
#define UNISU_PUB_PHASE2_OPS_H

int unisu_detach_registered_mounts(const char *ctl_path);
int unisu_cmd_resetprop(int argc, char **argv);
int unisu_cmd_post_fs_data(int argc, char **argv);
int unisu_cmd_boot_completed(int argc, char **argv);
int unisu_cmd_mounts(int argc, char **argv);
int unisu_cmd_kpm(int argc, char **argv);

#endif /* UNISU_PUB_PHASE2_OPS_H */
