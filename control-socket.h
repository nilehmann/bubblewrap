/* bubblewrap
 * Copyright (C) 2016 Alexander Larsson
 * SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library. If not, see <http://www.gnu.org/licenses/>.
 *
 */

#pragma once

#include <stddef.h>

#include "utils.h"

#define CONTROL_REQUEST_MAX 4096
#define CONTROL_MAX_ARGS 10

typedef enum {
  ACTION_RO_BIND,
  ACTION_BIND,
  ACTION_EXEC,
} Action;


typedef struct {
  Action action;
  char *argv[CONTROL_MAX_ARGS];
} ControlMessage;

bool  parse_control_message(void *buf, size_t len, ControlMessage *out);
ssize_t recv_control_message (int sockfd, void *buf, size_t size, int fds[], int max_fds);
ssize_t send_control_message (int sockfd, void *buf, size_t size, int fds[], int max_fds);
void  create_seqpacket_pair (int sockets[2]);
int   send_mount_handoff (int         sockfd,
                          int         src,
                          const char *dest);
int   recv_mount_handoff (int    sockfd,
                          char  *buf,
                          size_t size,
                          int   *len);

int open_tree_attr (int dirfd, const char *path, unsigned int flags,
                    struct mount_attr *attr, size_t size);
