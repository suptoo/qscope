/*
 * adas_bus - QNX 8.0 Native Synchronous IPC Server (ChannelCreate / MsgReceive / MsgReply)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/dispatch.h>

typedef struct {
    int seq;
    double value;
} telemetry_msg_t;

int main(void) {
    name_attach_t *attach = name_attach(NULL, "adas_bus_ipc", 0);
    if (!attach) {
        perror("name_attach");
        return EXIT_FAILURE;
    }
    printf("[adas_bus_server] Listening on QNX GNS name 'adas_bus_ipc' (chid=%d)\n", attach->chid);

    telemetry_msg_t msg;
    while (1) {
        int rcvid = MsgReceive(attach->chid, &msg, sizeof(msg), NULL);
        if (rcvid == -1) {
            perror("MsgReceive");
            break;
        }
        if (rcvid == 0) {
            /* Kernel pulse received */
            continue;
        }
        double ack = msg.value * 2.0;
        MsgReply(rcvid, EOK, &ack, sizeof(ack));
    }
    name_detach(attach, 0);
    return EXIT_SUCCESS;
}
