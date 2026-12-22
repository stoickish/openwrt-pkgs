// SPDX-License-Identifier: ISC
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <grp.h>
#include <linux/filter.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <pwd.h>
#include <netpacket/packet.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "policy.h"

static int Fail(const char *operation) {
  perror(operation);
  return EXIT_FAILURE;
}

static int ParseType(const char *text) {
  if (strlen(text) != 6 || strncmp(text, "0x", 2) != 0 ||
      strspn(text + 2, "0123456789abcdefABCDEF") != 4) {
    return -1;
  }
  return (int)strtol(text + 2, NULL, 16);
}

static int AttachFilter(int fd) {
  // Discard only this socket's copy, before it enters the receive queue.
  struct sock_filter discard[] = {BPF_STMT(BPF_RET | BPF_K, 0)};
  struct sock_fprog program = {.len = 1, .filter = discard};
  int lock = 1;
  if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program))) {
    return -1;
  }
  return setsockopt(fd, SOL_SOCKET, SO_LOCK_FILTER, &lock, sizeof(lock));
}

// Re-resolve the configured device on deletion, rename or lost notifications.
// A false negative here would leave a socket on the wrong device.
static int LinkChanged(struct nlmsghdr *header, unsigned int length,
                       int index, const char *name) {
  for (; NLMSG_OK(header, length); header = NLMSG_NEXT(header, length)) {
    if (NLMSG_ALIGN(header->nlmsg_len) > length ||
        header->nlmsg_type == NLMSG_ERROR || header->nlmsg_type == NLMSG_OVERRUN) {
      return 1;
    }
    if (header->nlmsg_type != RTM_NEWLINK && header->nlmsg_type != RTM_DELLINK) {
      continue;
    }
    if (header->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg))) {
      return 1;
    }
    struct ifinfomsg *link = NLMSG_DATA(header);
    if (link->ifi_index != index) {
      continue;
    }
    if (header->nlmsg_type == RTM_DELLINK) {
      return 1;
    }
    int size = IFLA_PAYLOAD(header);
    for (struct rtattr *attr = IFLA_RTA(link); RTA_OK(attr, size);
         attr = RTA_NEXT(attr, size)) {
      if (attr->rta_type == IFLA_IFNAME &&
          (RTA_PAYLOAD(attr) != strlen(name) + 1 ||
           memcmp(RTA_DATA(attr), name, strlen(name) + 1))) {
        return 1;
      }
    }
    if (size != 0) {
      return 1;
    }
  }
  return length != 0;
}

static _Noreturn void Monitor(int packet, int route, int index, const char *name) {
  struct pollfd sockets[] = {
      {.fd = packet, .events = POLLIN}, {.fd = route, .events = POLLIN}};
  // Default SIGTERM/SIGINT actions close both sockets, including during poll.
  // Avoid stdio and libc teardown after installing the syscall filter.
  for (;;) {
    if (poll(sockets, 2, -1) < 0 || sockets[0].revents ||
        sockets[1].revents != POLLIN) {
      _exit(EXIT_FAILURE);
    }
    _Alignas(struct nlmsghdr) char buffer[16384];
    ssize_t length = read(route, buffer, sizeof(buffer));
    if (length <= 0 || length == (ssize_t)sizeof(buffer) ||
        LinkChanged((struct nlmsghdr *)buffer, (unsigned int)length, index, name)) {
      _exit(EXIT_FAILURE);
    }
  }
}

int main(int argc, char **argv) {
  int check = argc == 4 && !strcmp(argv[1], "--check");
  if (check) {
    ++argv;
    --argc;
  }
  int type = argc == 3 ? ParseType(argv[2]) : -1;
  if (type < 0x0600 || !argv[1][0] || strlen(argv[1]) >= IFNAMSIZ ||
      strpbrk(argv[1], "/: \t\r\n\v\f") || !strcmp(argv[1], ".") ||
      !strcmp(argv[1], "..")) {
    fprintf(stderr, "Usage: ethertype-sink INTERFACE 0xNNNN (>= 0x0600)\n");
    return 2;
  }

  struct passwd *account = getpwnam("nobody");
  if (!account || !account->pw_uid || !account->pw_gid) {
    fprintf(stderr, "Unprivileged nobody account required\n");
    return EXIT_FAILURE;
  }
  uid_t uid = account->pw_uid;
  gid_t gid = account->pw_gid;
  if (check) {
    printf("0x%04x\n", type);
    return 0;
  }

  // Subscribe before resolving the name to avoid a race with renames.
  int route = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  struct sockaddr_nl group = {.nl_family = AF_NETLINK, .nl_groups = RTMGRP_LINK};
  if (route < 0 || bind(route, (struct sockaddr *)&group, sizeof(group))) {
    return Fail("link notifications");
  }
  unsigned int index = if_nametoindex(argv[1]);
  if (!index) {
    return Fail(argv[1]);
  }

  // Protocol zero keeps the socket inactive until the device-specific bind.
  int fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return Fail("socket");
  }
  if (AttachFilter(fd)) {
    return Fail("socket filter");
  }
  struct sockaddr_ll address = {
      .sll_family = AF_PACKET,
      .sll_protocol = htons((uint16_t)type),
      .sll_ifindex = (int)index,
  };
  if (bind(fd, (struct sockaddr *)&address, sizeof(address))) {
    return Fail("bind");
  }
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || setgroups(0, NULL) ||
      setgid(gid) || setuid(uid)) {
    return Fail("drop privileges");
  }

  if (RestrictCalls()) {
    return Fail("seccomp");
  }
  Monitor(fd, route, (int)index, argv[1]);
}
