#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "observer.h"

#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL

char LICENSE[] SEC("license") = "Dual BSD/GPL";

const volatile __u32 target_tgid;

/* Syscall entry time per thread */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);   /* pid_tgid */
	__type(value, __u64); /* entry time, ns */
} syscall_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct syscall_stats);
} stats SEC(".maps");

static __always_inline bool is_target(__u64 pid_tgid)
{
	return (pid_tgid >> 32) == target_tgid;
}

static __always_inline struct syscall_stats *this_cpu_stats(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&stats, &zero);
}

static __always_inline __u32 duration_bucket(__u64 ns)
{
	/* TODO 1: Map ns to a bucket: <10us, <100us, <1ms, <10ms, >=10ms. */

	/* < 10 us */
	if (ns < 10 * NSEC_PER_USEC)
		return 0;

	/* < 100 us */
	if (ns < 100 * NSEC_PER_USEC)
		return 1;

	/* < 1 ms */
	if (ns < NSEC_PER_MSEC)
		return 2;

	/* < 10 ms */
	if (ns < 10 * NSEC_PER_MSEC)
		return 3;

	/* >= 10 ms */
	return 4;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int on_sys_enter(void *ctx)
{
	/*
	 * TODO 2: If the current thread belongs to target_tgid, store the
	 * entry timestamp (bpf_ktime_get_ns()) in syscall_start, keyed by
	 * pid_tgid. Increment start_failures if the update fails.
	 */

	__u64 pid_tgid = bpf_get_current_pid_tgid(); /* TGID << 32 | TID */
	struct syscall_stats *s;
	__u64 time;
	int success;

	/* Ignore other processes. */
	if (!is_target(pid_tgid))
		return 0;

	/* Save the entry time for this thread. */
	time = bpf_ktime_get_ns();
	success =
		bpf_map_update_elem(&syscall_start, &pid_tgid, &time, BPF_ANY);
	if (success < 0) {
		/* Could not save it (e.g. map full). */
		s = this_cpu_stats();
		if (s)
			s->start_failures++;
	}

	return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int on_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
	/*
	 * TODO 3: For target threads:
	 *  - look up the entry timestamp; if missing, increment unmatched_exits
	 *  - compute the duration, delete the entry from syscall_start
	 *  - increment the matching duration_hist bucket
	 *  - increment errors if ctx->ret < 0
	 */

	__u64 pid_tgid = bpf_get_current_pid_tgid(); /* TGID << 32 | TID */
	struct syscall_stats *s;
	__u64 *start;
	__u64 duration;
	__u32 bucket;

	/* Ignore other processes. */
	if (!is_target(pid_tgid))
		return 0;

	s = this_cpu_stats();
	if (!s)
		return 0;

	/* Find the entry time saved by on_sys_enter(). */
	start = bpf_map_lookup_elem(&syscall_start, &pid_tgid);
	if (!start) {
		/* Entered before we attached, or the save failed. */
		s->unmatched_exits++;
		return 0;
	}

	/* Read the value before deleting the entry. */
	duration = bpf_ktime_get_ns() - *start;
	bpf_map_delete_elem(&syscall_start, &pid_tgid);

	/* Add to the histogram (bounds check for the verifier). */
	bucket = duration_bucket(duration);
	if (bucket >= SYSCALL_HIST_BUCKETS)
		bucket = SYSCALL_HIST_BUCKETS - 1;
	s->duration_hist[bucket]++;

	/* Negative return value = error (-errno). */
	if (ctx->ret < 0)
		s->errors++;

	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int on_thread_exit(void *ctx)
{
	/* TODO 4: Remove the exiting target thread's entry from syscall_start. */
	__u64 pid_tgid = bpf_get_current_pid_tgid(); /* TGID << 32 | TID */
	
	/* Ignore other processes. */
	if (!is_target(pid_tgid))
		return 0;

	bpf_map_delete_elem(&syscall_start, &pid_tgid);
	return 0;
}
