#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include "event.h"
#include "pcap.h"
#include "capture.skel.h"

static volatile sig_atomic_t running = 1;

static void stop_capture(int sig)
{
    (void)sig;
    running = 0;
}

static int run_capture(const char *interface, struct ring_buffer *rb, struct bpf_tc_hook *hook,
                       struct bpf_tc_opts filters[2], int *attached)
{
    /* clsact can be shared with filters installed by other programs. */
    int ret = bpf_tc_hook_create(hook);
    if (ret && ret != -EEXIST) {
        fprintf(stderr, "create clsact: %s\n", strerror(-ret));
        return 1;
    }

    // Attaching bpf hook functions to kernel
    for (int i = 0; i < 2; i++) {
        hook->attach_point = i == 0 ? BPF_TC_INGRESS : BPF_TC_EGRESS;
        ret = bpf_tc_attach(hook, &filters[i]);
        if (ret) {
            fprintf(stderr, "attach %s: %s\n", i == 0 ? "RX" : "TX", strerror(-ret));
            return 1;
        }
        (*attached)++;
    }

    // Running event loop
    fprintf(stderr, "Listening on %s (RX and TX). Ctrl+C to stop.\n", interface);
    while (running) {
        int ret = ring_buffer__poll(rb, 100);
        if (ret < 0 && ret != -EINTR) {
            fprintf(stderr, "ring_buffer__poll: %s\n", strerror(-ret));
            return 1;
        }
    }
    return 0;
}

static int detach_filters(struct bpf_tc_hook *hook, const struct bpf_tc_opts filters[], int attached)
{
    int status = 0;

    while (attached > 0) {
        int i = --attached;
        struct bpf_tc_opts id = { .sz = sizeof(id), .handle = filters[i].handle, .priority = filters[i].priority };
        hook->attach_point = i == 0 ? BPF_TC_INGRESS : BPF_TC_EGRESS;
        int err = bpf_tc_detach(hook, &id);
        if (err) {
            fprintf(stderr, "detach TC filter: %s\n", strerror(-err));
            status = 1;
        }
    }

    return status;
}

static struct capture *load_capture(void)
{
    struct capture *skel = capture__open();
    if (!skel) {
        perror("capture__open");
        return NULL;
    }

    /* The BPF program uses the CPU ID as its staging array index. */
    int cpus = libbpf_num_possible_cpus();
    int load_error = cpus > 0 ? bpf_map__set_max_entries(skel->maps.staging, cpus) : -EINVAL;
    if (!load_error)
        load_error = capture__load(skel);
    if (load_error) {
        fprintf(stderr, "prepare capture: %s\n", strerror(-load_error));
        capture__destroy(skel);
        return NULL;
    }
    return skel;
}

static int capture_on_interface(struct capture *skel, const char *interface, unsigned int index, FILE *file)
{
    int attached = 0;
    struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, file, NULL);
    struct bpf_tc_hook hook = { .sz = sizeof(hook), .ifindex = index, .attach_point = BPF_TC_INGRESS };
    struct bpf_tc_opts filters[2] = {
        { .sz = sizeof(filters[0]), .prog_fd = bpf_program__fd(skel->progs.capture_ingress) },
        { .sz = sizeof(filters[1]), .prog_fd = bpf_program__fd(skel->progs.capture_egress) },
    };

    if (!rb) {
        perror("ring_buffer__new");
        return 1;
    }

    int status = run_capture(interface, rb, &hook, filters, &attached);

    // Detaching filters after capture ended
    if (detach_filters(&hook, filters, attached))
        status = 1;

    ring_buffer__free(rb);
    return status;
}

int main(int argc, char **argv)
{
    // Validating input parameters
    if (argc != 2 && argc != 3) {
        fprintf(stderr, "Usage: %s INTERFACE [OUTPUT.pcap]\n", argv[0]);
        return 1;
    }
    unsigned int index = if_nametoindex(argv[1]);
    if (!index) {
        perror("if_nametoindex");
        return 1;
    }

    // Stopping capture on terminating signals
    struct sigaction sa = { .sa_handler = stop_capture };
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) || sigaction(SIGTERM, &sa, NULL)) {
        perror("sigaction");
        return 1;
    }

    // Loading capture to kernel
    struct capture *skel = load_capture();
    if (!skel)
        return 1;

    // Initiating capture file in case specified
    FILE *file = NULL;
    if (argc == 3) {
        file = fopen(argv[2], "wbx");
        if (!file || !write_pcap_header(file)) {
            perror("create capture");
            if (file)
                fclose(file);
            capture__destroy(skel);
            return 1;
        }
    }

    // Creating and running capture cycle
    int status = capture_on_interface(skel, argv[1], index, file);

    // Printing corresponding messages after capturing ended
    __u32 key = 0;
    __u64 missed = 0;
    if (!bpf_map_lookup_elem(bpf_map__fd(skel->maps.missed), &key, &missed))
        fprintf(stderr, "\nMissed captures: %llu\n", (unsigned long long)missed);

    if (file && fclose(file)) {
        perror("close capture");
        status = 1;
    }
    capture__destroy(skel);
    return status;
}
