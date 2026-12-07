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
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library. If not, see <http://www.gnu.org/licenses/>.
 *
 */

#include "config.h"

#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>

#include "utils.h"
#include "control-socket.h"

void
create_fd_socketpair (int sockets[2])
{
  if (socketpair (AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) != 0)
    die_with_error ("Can't create mount handoff socket");
}

/* Send DEST and the fd SRC as one message. Returns -1 with errno set on
   failure (e.g. EPIPE if the peer exited; never raises SIGPIPE). */
int
send_mount_request (int sockfd, int src, const char *dest)
{
  const ssize_t control_len_snd = CMSG_SPACE(sizeof(int));
  _Alignas(struct cmsghdr) char control_buf_snd[control_len_snd];

  struct iovec iov = { .iov_base = (char *) dest, .iov_len = strlen (dest) + 1 };
  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = control_buf_snd,
    .msg_controllen = control_len_snd,
  };

  struct cmsghdr *cmsg = CMSG_FIRSTHDR (&msg);
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  cmsg->cmsg_len = CMSG_LEN (sizeof src);
  memcpy (CMSG_DATA (cmsg), &src, sizeof src);

  if (TEMP_FAILURE_RETRY (sendmsg (sockfd, &msg, MSG_NOSIGNAL)) < 0)
    return -1;
  return 0;
}

/* Receive a message sent by send_mount_request() into BUF. *LEN is set to
   recvmsg()'s result: 0 means the peer hung up, -1 an error (errno set).
   Returns the received fd, or -1 if there was none or the message was
   truncated (a received fd is closed then). */
int
read_mount_request (int sockfd, char *buf, size_t size, int *len)
{
  const ssize_t control_len_rcv = CMSG_SPACE(sizeof(int));
  _Alignas(struct cmsghdr) char control_buf_rcv[control_len_rcv];

  struct iovec iov = { .iov_base = buf, .iov_len = size };
  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = control_buf_rcv,
    .msg_controllen = control_len_rcv,
  };

  *len = TEMP_FAILURE_RETRY (recvmsg (sockfd, &msg, MSG_CMSG_CLOEXEC));
  if (*len <= 0)
    return -1;

  int fd = -1;
  struct cmsghdr *cmsg;
  for (cmsg = CMSG_FIRSTHDR (&msg); cmsg; cmsg = CMSG_NXTHDR (&msg, cmsg))
    {
      if (cmsg->cmsg_level == SOL_SOCKET &&
          cmsg->cmsg_type == SCM_RIGHTS &&
          cmsg->cmsg_len == CMSG_LEN (sizeof fd))
        memcpy (&fd, CMSG_DATA (cmsg), sizeof fd);
    }

  if (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))
    {
      if (fd >= 0)
        close (fd);
      return -1;
    }

  return fd;
}

int
open_tree_attr (int dirfd, const char *path, unsigned int flags,
                struct mount_attr *attr, size_t size)
{
  return syscall (SYS_open_tree_attr, dirfd, path, flags, attr, size);
}
