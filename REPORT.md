# eBPF Observer — Report

Team: Ioana-Ruxandra Banu, Ilinca Savu

## 1. Overview

We completed the syscall observer (TODO 1–6): an eBPF tool that attaches to a process by PID and prints, every second, how many system calls the process made, how many failed, and how long they took (5-bucket histogram). We then ran it on the provided workloads with `run.sh` and analysed the differences between shared memory, UNIX sockets and TCP sockets.

## 2. Test environment

- Machine: course VM (VirtualBox), Ubuntu 26.04
- Kernel: 7.0.0-38-generic
- CPUs: 2
- Nothing else was running during the measurements.
- Build: `bazel build //...`; all runs: `./build_and_run.sh` (calls `run.sh` for every workload / IPC / role).
- Submitted results are in `final-results/` (a copy of `results/`, so a new run does not overwrite them).

We first developed on WSL2. The code builds and loads there, but the observer only reports zeros (see section 8.1), so all measurements were taken on the VM.

## 3. How the observer works

**Kernel side (`observer/observer.bpf.c`).**

- `raw_syscalls/sys_enter`: if the current thread belongs to the target process (`pid_tgid >> 32 == target_tgid`), save `bpf_ktime_get_ns()` in the hash map `syscall_start`, keyed by `pid_tgid`. The key is per thread because several threads of a process can be inside syscalls at the same time. If the update fails (map full), `start_failures` is incremented.
- `raw_syscalls/sys_exit`: look up the entry time. If it is missing, increment `unmatched_exits`. Otherwise compute the duration, delete the entry, add 1 to the matching histogram bucket (`duration_bucket()`), and count an error if `ctx->ret < 0`. The value is read before the entry is deleted, and the bucket index is clamped so the verifier can prove the array access is in bounds.
- `sched/sched_process_exit`: delete the entry of a target thread that exits. Without this, a thread that dies inside a syscall that never returns (`exit`, `exit_group`) would leave its entry in the map forever.

The statistics live in a `PERCPU_ARRAY` with one element: each CPU updates its own copy, so no atomic operations are needed.

**User side (`observer/main.c`).**

Every second, `read_totals()` reads the per-CPU map with one `bpf_map__lookup_elem()` call (buffer of `ncpus * sizeof(struct syscall_stats)` bytes) and sums the copies. The kernel counters only grow, so `stats_sub()` subtracts the previous totals to get the values for the last interval, which are printed as one JSON line.

## 4. Validation

Before running the workloads we checked the observer on processes whose behaviour we know.

**Python, 500 sleeps of 10 ms** (`python3 -c 'import time; [time.sleep(0.01) for _ in range(500)]'`):

```json
{"timestamp":1797082119,"pid":5245,"syscall_count":87,"syscall_errors":0,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[0,0,0,0,87]}
{"timestamp":1797082120,"pid":5245,"syscall_count":92,"syscall_errors":0,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[0,0,0,0,92]}
```

Each `time.sleep(0.01)` is one `clock_nanosleep` syscall of at least 10 ms, so every call lands in the last bucket. About 86–92 per second instead of 100, because each sleep takes slightly more than 10 ms. The first sample has `unmatched_exits: 1` (the sleep in progress when we attached); after the process exits the observer reports zeros.

**Shell loop** (`while true; do cat /etc/hostname > /dev/null; sleep 0.01; done`):

```json
{"timestamp":1797076763,"pid":5560,"syscall_count":896,"syscall_errors":56,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[780,1,54,30,31]}
```

Around 800–1100 syscalls/s, mostly under 10 µs. The ≥10 ms bucket matches the number of iterations per second: bash waits (`wait4`) for `sleep 0.01`. `syscall_errors` is exactly 1/16 of `syscall_count`, i.e. one failing syscall per iteration (most likely `wait4` returning `ECHILD` after the child was already reaped), which is normal bash behaviour.

## 5. Results

Averages per one-second sample (all samples of a run). Generated with:

```bash
for f in final-results/*.json; do
  [ -s "$f" ] || continue
  b=$(basename "$f" .json); role=${b##*-}; rest=${b%-*}; ipc=${rest##*-}; w=${rest%-*}
  jq -s -r --arg w "$w" --arg i "$ipc" --arg r "$role" '
    "| \($w) | \($i) | \($r) | \(length) | \(map(.syscall_count)|add/length|floor) | \(map(.syscall_errors)|add/length|floor) | "
    + (map(.syscall_duration_histogram)|transpose|map(add/length|floor|tostring)|join(" | ")) + " |"' "$f"
done
```

| Workload | IPC | Role | Samples | Avg syscalls/s | Avg errors/s | <10µs | <100µs | <1ms | <10ms | ≥10ms |
|---|---|---|---|---|---|---|---|---|---|---|
| cpu-intensive | net | consumer | 15 | 666 | 0 | 622 | 43 | 0 | 0 | 0 |
| cpu-intensive | net | producer | 17 | 587 | 0 | 540 | 46 | 0 | 0 | 0 |
| cpu-intensive | shm | consumer | 118 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| cpu-intensive | shm | producer | 299 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| cpu-intensive | unix | consumer | 21 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| cpu-intensive | unix | producer | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| io-intensive | net | consumer | 40 | 750 | 0 | 371 | 127 | 2 | 249 | 0 |
| io-intensive | net | producer | 45 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| io-intensive | shm | consumer | 39 | 862 | 0 | 282 | 277 | 46 | 255 | 0 |
| io-intensive | shm | producer | 43 | 566 | 0 | 331 | 3 | 2 | 229 | 0 |
| io-intensive | unix | consumer | 37 | 811 | 0 | 366 | 173 | 1 | 269 | 0 |
| io-intensive | unix | producer | 32 | 306 | 0 | 303 | 0 | 0 | 0 | 1 |
| market-data | net | consumer | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| market-data | net | producer | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| market-data | shm | consumer | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| market-data | shm | producer | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| market-data | unix | consumer | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| market-data | unix | producer | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

The averages are rounded down, so runs with very few syscalls show 0. Totals over the whole run, for the consumers:

| Consumer | Samples | Total syscalls | Errors | Histogram (total) | % per bucket |
|---|---|---|---|---|---|
| cpu-intensive net | 15 | 10001 | 1 | [9343, 646, 12, 0, 0] | 93 / 6 / 0 / 0 / 0 |
| cpu-intensive unix | 21 | 15 | 1 | [4, 10, 1, 0, 0] | 26 / 66 / 6 / 0 / 0 |
| cpu-intensive shm | 118 | 8 | 1 | [4, 2, 2, 0, 0] | 50 / 25 / 25 / 0 / 0 |
| io-intensive net | 40 | 30030 | 0 | [14841, 5117, 84, 9978, 10] | 49 / 17 / 0 / 33 / 0 |
| io-intensive unix | 37 | 30028 | 0 | [13544, 6425, 72, 9977, 10] | 45 / 21 / 0 / 33 / 0 |
| io-intensive shm | 39 | 33649 | 0 | [11031, 10810, 1813, 9972, 23] | 32 / 32 / 5 / 29 / 0 |

Example: the last sample of `final-results/cpu-intensive-shm-consumer.json`, when the process exits. These are the only syscalls the consumer made in 118 seconds:

```json
{"timestamp":1797081466,"pid":4007,"syscall_count":8,"syscall_errors":1,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[4,2,2,0,0]}
```

**market-data: all files contain only zeros.** The workload ends in a few milliseconds, before the observer attaches (section 8.2). Several producer files are also zero for the same reason: the producer finishes quickly, while `run.sh` keeps the observer running until the consumer is done.

**The variants of a workload do not do the same amount of work**, so run times cannot be compared between them. In cpu-intensive, the shm variant processes 50,000 values with 5,000 Collatz sequences each (250 million sequences), the socket variants 10,000 values with 3,000 each (30 million). This is why shm ran for 118 s and the socket variants for 15–21 s. We compare syscall counts and their distribution, which depend on how each variant transfers the data.

## 6. Analysis
 
### 6.1 Which IPC mechanism makes the most system calls, and why?
 
It depends on how often the program enters the kernel per message, not on the mechanism alone:
 
- **cpu-intensive:** `net` sends and receives each value separately, so **10,001 syscalls** for 10,000 values. `unix` batches them with a few `readv`/`writev` calls (**15**), and `shm` reads them from memory (**8**, all at exit).
- **io-intensive:** all variants handle one message at a time. The sockets need 3 syscalls per message (`recv`, `write`, `fsync`): **~30,030**. `shm` has no `recv` but makes the **most**, **33,649**, because of ~13,600 extra `futex` calls: `fsync` slows the consumer, the 100-slot buffer fills up, and the two sides keep waking each other through the kernel.
 
### 6.2 Why does the shm variant behave differently from the socket variants?
 
With shm the data never passes through the kernel; only synchronisation does, through `futex`, and only when a side has to wait. With sockets every transfer is a `send`/`recv`, but the kernel buffers the data, so the producer can run ahead without explicit synchronisation.
 
- **No waiting → almost no syscalls:** in cpu-intensive the shm consumer computed for two minutes with zero syscalls.
- **Waiting → `futex` syscalls:** in io-intensive the shm consumer has more calls of 10 µs–1 ms than the socket consumers (10,810 + 1,813 vs. ~5,100–6,400 + under 100), and the shm producer waits in the 1–10 ms bucket (229/s) while the buffer is full.
 
Trade-off: shm avoids copying through the kernel but must synchronise itself; sockets pay a syscall per transfer but the kernel handles buffering and waiting.
 
### 6.3 How does the histogram change between cpu-intensive and io-intensive?
 
- **cpu-intensive:** few and short syscalls. Even the net consumer (10,001 calls) has 93% under 10 µs and none over 1 ms.
- **io-intensive:** 750–860 syscalls/s, and about **one third (≈ 9,970 per run, one per update) in the 1–10 ms bucket**: `fsync`, one per update. At ~4 ms per update (37–40 s for 10,000), `fsync` dominates the run time.
 
cpu-intensive is limited by computation, io-intensive by the disk.

## 7. Thought process

1. **Understanding the skeleton.** We started from `example/` (a ~30-line syscall counter), which uses the same building blocks: tracepoints, a map, `bpf_get_current_pid_tgid()`, and a user-space loop reading the map. We also used `bpftool prog list` / `map list` / `map dump` while the observer was running, to see the loaded programs, the maps and their sizes (e.g. `stats` has one copy per CPU, 64 bytes each = 8 `__u64` fields).
2. **Implementation order.** TODO 1 → 6, one branch and pull request per TODO, so each step could be reviewed and merged before the next one depended on it (TODO 3 uses TODO 1 and the entries saved by TODO 2).
3. **Testing each step without the user side.** Until TODO 6 the observer prints only zeros, so we checked the kernel side directly with `bpftool map dump name syscall_start` (TODO 2: one entry per thread, timestamp changing) and `bpftool map dump name stats` (TODO 3: histogram growing). For TODO 4 we watched a `sleep` process exit and checked that no entry was left behind.
4. **Problems we hit:**
   - `bpftool` is not packaged for the WSL kernel; we used the binary from `linux-tools-generic`.
   - On WSL2 the observer printed zeros even with the right PID → PID namespaces (8.1). We moved all measurements to the VM, where the same code worked immediately.
   - market-data results were all zeros → we timed the workload and found it ends in a few milliseconds (8.2).

## 8. Limitations

### 8.1 PID namespaces (WSL2, containers)

`bpf_get_current_pid_tgid()` returns the PID in the root PID namespace, while the PID we pass on the command line is the one seen inside the namespace. WSL2 runs the distribution in its own PID namespace, so the two never match and nothing is counted. A fix would be to compare with `bpf_get_ns_current_pid_tgid()`, using the device and inode of the namespace the observer runs in.

### 8.2 Short workloads finish before the observer attaches

`market-data/updates.txt` has 100 lines and the producers send them without any delay. On the VM the consumer finishes in about 6 ms:

```console
$ time ../../bazel-bin/market-data/md-unix-consumer >/dev/null
real    0m0.006s
```

`run.sh` starts the observer after the consumer, and loading the eBPF programs takes much longer than that, so the process is already gone when the observer attaches (even `unmatched_exits` is 0). The same applies to some producers (e.g. io-intensive net), which finish before the observer attaches. We did not modify `run.sh` or the workloads; possible fixes would be a larger input or starting the target stopped (`SIGSTOP`), attaching, then sending `SIGCONT`.

### 8.3 Other

- The first sample of a run usually has `unmatched_exits: 1`: the syscall in progress when the observer attached.
- Syscalls made before the observer attaches (process start-up) are not counted.
- With 1-second samples, short runs give few samples.
- The variants of a workload do different amounts of work (e.g. 250M vs. 30M Collatz sequences in cpu-intensive), so only syscall patterns are compared, not run times.
- After the target exits the observer keeps printing zeros until it is stopped.
- The observer adds a small cost to every syscall on the system (the programs run for all processes and filter by PID).

## 9. Use of an LLM

We used Claude (Anthropic) in a chat.

- **Understanding the task and concepts:** summary of the assignment and skeleton; explanations of tracepoints, `pid_tgid`, BPF maps, per-CPU maps and the verifier (including a simplified analogy).
- **The TODOs:**
  - we asked for step-by-step guidance without the solution and wrote the code ourselves; the LLM pointed out mistakes and then formatted and commented the final version.
  - we used it to understand and unblock ourselves, but checked every step by building and running the code and by inspecting the maps with `bpftool`.
- **Debugging:** finding that WSL2 PID namespaces caused the zeros; measuring the market-data run time to explain the empty results.
- **Report:** structure of this report, the `jq` command for the table, and a first draft of the text, which we reviewed against our own results.
