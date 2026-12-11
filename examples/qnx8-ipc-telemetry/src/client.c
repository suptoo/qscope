/*
 * adas_bus - QNX 8.0 Native Synchronous IPC Client (MsgSend)
 */
#include <stdio.h>
#include <stdlib.h>
#include <sys/neutrino.h>
#include <sys/dispatch.h>

typedef struct {
    int seq;
    double value;
} telemetry_msg_t;

int main(void) {
    int coid = name_open("adas_bus_ipc", 0);
    if (coid == -1) {
        perror("name_open");
        return EXIT_FAILURE;
    }
    for (int i = 1; i <= 5; ++i) {
        telemetry_msg_t req = { .seq = i, .value = 21.5 + i };
        double resp = 0.0;
        if (MsgSend(coid, &req, sizeof(req), &resp, sizeof(resp)) == -1) {
            perror("MsgSend");
            break;
        }
        printf("[adas_bus_client] seq=%d sent=%.2f reply=%.2f\n", i, req.value, resp);
    }
    name_close(coid);
    return EXIT_SUCCESS;
}
