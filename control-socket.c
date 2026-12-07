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
create_seqpacket_pair (int sockets[2])
{
  if (socketpair (AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) != 0)
    die_with_error ("Can't create socketpair");
}

static const struct {
  const char  *name;
  Action  type;
} request_types[] = {
  { "ro-bind", ACTION_RO_BIND },
  { "bind",    ACTION_BIND },
  { "exec",    ACTION_EXEC },
};

/* Split BUF into its NUL-terminated fields, storing them in RES followed by
   a NULL. Returns the number of fields, or -1 if there are more than MAX - 1
   (no room left for the NULL). */
static int
split_fields (char *buf, int n, char **res, int max)
{
  int count = 0;
  char *start = buf;
  for (int i = 0; i < n; ++i)
    {
      if (buf[i] == '\0')
        {
          if (count == max - 1)
            return -1;
          res[count++] = start;
          start = buf + i + 1;
        }
    }
  res[count] = NULL;
  return count;
}

static bool
lookup_action (const char *name, Action *out)
{
  for (size_t i = 0; i < N_ELEMENTS (request_types); i++)
    if (strcmp (name, request_types[i].name) == 0)
      {
        *out = request_types[i].type;
        return true;
      }
  return 0;
}

static size_t
action_min_args (Action action)
{
  switch (action)
    {
      case ACTION_BIND:
      case ACTION_RO_BIND:
        return 2;
      case ACTION_EXEC:
      default:
        return 2;
    }
}

bool
parse_control_message (void *buf, size_t len, ControlMessage *out)
{
  int n = split_fields(buf, len, out->argv, CONTROL_MAX_ARGS);
  if (n <= 0)
    return false;
  if (!lookup_action(out->argv[0], &out->action))
    return false;
  if ((size_t) n < 1 + action_min_args(out->action))
    return false;

  return true;
}

/* Receive one message into BUF and the fds attached to it, up to MAX_FDS,
   into FDS; slots without an fd are left as they are, so fill FDS with -1
   first. Returns the message length, 0 if the peer hung up (or sent an empty
   message), -1 on error (errno set), or -2 if the message or its fds were
   truncated: no fds are returned then. */
ssize_t
recv_control_message (int sockfd, void *buf, size_t size, int fds[], int max_fds)
{
  const ssize_t control_len_rcv = CMSG_SPACE(sizeof(int) * max_fds);
  _Alignas(struct cmsghdr) char control_buf_rcv[control_len_rcv];

  struct iovec iov = { .iov_base = buf, .iov_len = size };
  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = control_buf_rcv,
    .msg_controllen = control_len_rcv,
  };

  ssize_t len = TEMP_FAILURE_RETRY (recvmsg (sockfd, &msg, MSG_CMSG_CLOEXEC));
  if (len == -1)
    return -1;

  struct cmsghdr *cmsg;
  for (cmsg = CMSG_FIRSTHDR (&msg); cmsg; cmsg = CMSG_NXTHDR (&msg, cmsg))
    {
      if (cmsg->cmsg_level == SOL_SOCKET &&
          cmsg->cmsg_type == SCM_RIGHTS &&
          cmsg->cmsg_len <= CMSG_LEN (max_fds * sizeof (int)))
      {
        memcpy (fds, CMSG_DATA (cmsg), cmsg->cmsg_len - CMSG_LEN (0));
        break;
      }
    }

  if (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))
    {
      for (int i = 0; i < max_fds && fds[i] != -1; i++)
        {
          close (fds[i]);
          fds[i] = -1;
        }
      return -2;
    }

  return len;
}

/* Send BUF as one message with the fds in FDS attached: up to MAX_FDS of
   them, stopping at the first -1. Our copies of the fds stay open. Returns -1
   with errno set on failure (e.g. EPIPE if the peer exited; never raises
   SIGPIPE). */
ssize_t
send_control_message (int sockfd, void *buf, size_t len, int fds[], int max_fds)
{
  int fds_len = 0;
  while (fds_len < max_fds && fds[fds_len] != -1) fds_len++;
  if (fds_len == 0)
    return TEMP_FAILURE_RETRY( send (sockfd, buf, len, MSG_NOSIGNAL));


  const ssize_t control_len_snd = CMSG_SPACE(sizeof(int) * fds_len);
  _Alignas(struct cmsghdr) char control_buf_snd[control_len_snd];

  struct iovec iov = { .iov_base = buf, .iov_len = len };
  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = control_buf_snd,
    .msg_controllen = control_len_snd,
  };

  struct cmsghdr *cmsg = CMSG_FIRSTHDR (&msg);
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  cmsg->cmsg_len = CMSG_LEN (fds_len * sizeof (int));
  memcpy (CMSG_DATA (cmsg), fds, fds_len * sizeof (int));

  return TEMP_FAILURE_RETRY (sendmsg (sockfd, &msg, MSG_NOSIGNAL));
}

/* Send DEST and the fd SRC as one message. Returns -1 with errno set on
   failure (e.g. EPIPE if the peer exited; never raises SIGPIPE). */
int
send_mount_handoff (int sockfd, int src, const char *dest)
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

/* Receive a message sent by send_mount_handoff() into BUF. *LEN is set to
   recvmsg()'s result: 0 means the peer hung up, -1 an error (errno set).
   Returns the received fd, or -1 if there was none or the message was
   truncated (a received fd is closed then). */
int
recv_mount_handoff (int sockfd, char *buf, size_t size, int *len)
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
