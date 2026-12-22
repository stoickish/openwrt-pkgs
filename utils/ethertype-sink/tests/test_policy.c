// SPDX-License-Identifier: ISC
#define main SinkMain
#include "../src/ethertype-sink.c"
#undef main
#include <assert.h>

int main(void) {
  struct {
    struct nlmsghdr header;
    struct ifinfomsg link;
    struct rtattr attr;
    char name[8];
  } event = {
      .header = {.nlmsg_len = sizeof(event), .nlmsg_type = RTM_NEWLINK},
      .link = {.ifi_index = 3},
      .attr = {.rta_type = IFLA_IFNAME, .rta_len = RTA_LENGTH(8)},
      .name = "renamed",
  };
  assert(LinkChanged(&event.header, sizeof(event), 3, "sink0"));
  assert(!LinkChanged(&event.header, sizeof(event), 3, "renamed"));
  assert(!LinkChanged(&event.header, sizeof(event), 4, "sink0"));
  assert(LinkChanged(&event.header, 1, 3, "sink0"));
  assert(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
  assert(RestrictCalls() == 0);
  errno = 0;
  if (socket(AF_INET, SOCK_DGRAM, 0) != -1 || errno != EPERM) _exit(1);
  if (write(STDERR_FILENO, "x", 1) != -1 || errno != EPERM) _exit(2);
  if (sendto(-1, "", 0, 0, NULL, 0) != -1 || errno != EPERM) _exit(3);
  _exit(0);
}
