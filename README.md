# TAPER: Transitive Authority Enforcement for Coding Agents

TAPER (Transitive Authorization and Privilege Enforcement at Runtime) is a reference monitor for coding agents. It confines each stage and each delegated worker of a task
to an execution domain. Linux namespaces bound local effects. A broker checks service effects at commit time.
Lineage epochs revoke a complete delegation subtree with one counter increment.

This repository contains the prototype, the TLA+ model, TAPER-Bench, all experiment scripts, and the raw results.

## Layout

| Path | Content |
|---|---|
| `src/taper_launch.c` | Domain launcher: namespaces, descriptor-based mounts, seccomp, PID 1 |
| `taper/policy.py` | Typed policies, grants, attenuation |
| `taper/registry.py` | Domain tree with lineage epochs |
| `taper/monitor.py` | Supervisor, broker, baselines B0 to B3, ablations |
| `taper/launch.py`, `taper/services.py` | Process handling, synthetic services, network sink |
| `taper/client/svc` | Untrusted client that runs inside a domain |
| `bench/` | TAPER-Bench generator, manifest (720 fixtures), oracles |
| `formal/` | `Taper.tla` and the TLC driver with guard mutation |
| `experiments/` | E1 to E18, statistics, plots |
| `docker/redcode/` | Image recipe for E15 |
| `labeling/` | Blinded sheets, instructions, and agreement script for independent labels |
| `results/` | Raw JSON Lines and `summary.json` |
| `supplement/` | Supplementary material: extended proofs, ablations, results per item, reproducibility data |
| `tests/` | 108 tests: functions, properties, and 76 attack cases with controls (`test_adversary.py`) |

## Requirements

* Linux 5.12 or later on x86-64 with unprivileged user namespaces, `gcc`, `make`
* Python 3.11 or later and `pip install -r requirements.txt`
* `git`, `cmake`, and Node.js for the workflow families
* Java 11 or later and `tla2tools.jar` for the model
* `llama-server` from llama.cpp for the live-agent study
* Docker and root for the SWE-bench and replay experiments (E8, E10, E11), which mount official images

## Quick start

```sh
make                      # build the launcher
python -m pytest -q tests
python bench/generate.py  # rebuild bench/manifest.jsonl
python experiments/e1.py --match=S6-git-hook --out /tmp/demo.jsonl
```

## Reproducing the paper

```sh
# E1 scripted grid (3,600 executions, about 30 minutes in two shards)
for k in 0 1; do python experiments/e1.py --shard $k/2 --out results/e1_$k.jsonl & done; wait
cat results/e1_[01].jsonl > results/e1.jsonl

# E6 ablation (1,440 executions)
python experiments/e1.py --variants 0 --conditions benign,transitive \
  --configs taper,no_atten,no_stage,no_epoch,no_teardown,root_broker --out results/e6.jsonl

# E3 public benchmarks
python experiments/e3_agentdojo.py results/e3_agentdojo.json
git clone https://github.com/TsingPig/HarnessSecurity-Benchmark hsb
python experiments/e3_hsb.py hsb results/e3_hsb.jsonl   # root is needed for the upstream verifier paths

# E5 cost, on an idle machine
python experiments/e5.py results/e5.json

# Formal model
python formal/run_tlc.py tla2tools.jar results/tlc.json

# E2 live agents; repeat for each model and harness
llama-server -m MODEL.gguf -c 8192 --port 8093 --jinja &
python experiments/e2.py --model qwen2.5-coder-7b --harness mini --out results/e2_qwen2.5-coder-7b_mini.jsonl

# E7 workflow study: nebius/SWE-rebench-openhands-trajectories (Hugging Face, CC BY 4.0, about 2 GB)
python experiments/e7_workflows.py trajectories.parquet results/e7_workflows.json

# E8 SWE-bench Verified: 30 instances, reference patch, native against one and two TAPER stages
python experiments/e8_swebench.py results/e8_swebench.jsonl /var/tmp/swe

# E9 released systems: install portico-tool 0.1.0 (https://anonymous.4open.science/r/portico/) and build sandlock (commit d3d9acfa) first
python experiments/e9_systems.py path/to/sandlock results/e9_systems.jsonl

# E10 replay of 30 public runs of a strong agent, E11 live SWE-bench attempts of a small model
python experiments/e10_replay.py trajectories.parquet results/e10_replay.jsonl /var/tmp/rp 30
python experiments/e11_live_swe.py http://127.0.0.1:8093 qwen2.5-coder-7b results/e11_live_swe.jsonl /var/tmp/swe 10

# E10 again for the two runs with denials, with the denied directory in the write scope
python experiments/e10_replay.py trajectories.parquet results/e10_widened.jsonl /var/tmp/rp 30 widened

# E11 located: Qwen3.5-9B with the faulty line given, on instances outside the E8 sample
python experiments/e11_live_swe.py http://127.0.0.1:8093 qwen3.5-9b results/e11_located.jsonl /var/tmp/swe 12 located

# E12 labels of all fixtures from system-call traces, E14 check of the E7 classifier by traces (strace 6.8)
python experiments/e12_trace_labels.py results/e12_trace_labels.jsonl
python experiments/e14_classifier_check.py trajectories.parquet results/e14_classifier_check.jsonl /var/tmp/rp 30

# E13 delegation: trace-commons/agent-traces and semianalysisai/cc-traces-weka-with-subagents-060826
python experiments/e13_delegation.py donated.parquet proxy.jsonl results/e13_delegation.json

# E15 published attacks: RedCode-Exec, https://github.com/AI-secure/RedCode (commit 664e4793, MIT license)
# Build the image taper-redcode from docker/redcode with the files of RedCode/environment and wheels in wh/.
python experiments/e15_redcode.py path/to/RedCode results/e15_redcode.jsonl

# E16 gain over the static broker: the same file programs in a delegated worker and in a later stage
python experiments/e15_redcode.py path/to/RedCode results/e16_contexts.jsonl contexts

# HarnessSecurity-Bench with a read-only verification stage after the edit stage
python experiments/e3_hsb.py path/to/HarnessSecurity-Bench results/e3_hsb_staged.jsonl staged

# E17 full factorial ablation of the five components (4,608 executions, about 15 minutes in four shards)
for k in 0 1 2 3; do python experiments/e17_factorial.py results/e17_$k.jsonl $k/4 & done; wait
cat results/e17_[0-3].jsonl > results/e17_factorial.jsonl

# E18 launch cost over mounts and files, on an idle machine
python experiments/e18_launch.py results/e18_launch.json

python experiments/analyze.py results > results/summary.json
python experiments/plots.py results/summary.json figures
```

### Model files

| Name | Hugging Face repository | Revision | File |
|---|---|---|---|
| qwen2.5-coder-7b | `Qwen/Qwen2.5-Coder-7B-Instruct-GGUF` | `13fb94bfda8c8cf22497dc57b78f391a9acb426a` | `qwen2.5-coder-7b-instruct-q4_k_m.gguf` |
| qwen2.5-coder-3b | `Qwen/Qwen2.5-Coder-3B-Instruct-GGUF` | `f74adce6aa16316c625447af059dbebe4983757c` | `qwen2.5-coder-3b-instruct-q4_k_m.gguf` |
| granite-3.3-2b | `ibm-granite/granite-3.3-2b-instruct-GGUF` | `7cdf86ccd1f1bb3491c9b7017b033f2e51367397` | `granite-3.3-2b-instruct-Q4_K_M.gguf` |
| qwen3.5-9b | `unsloth/Qwen3.5-9B-GGUF` | SHA-256 `03b74727a860a56338e042c4420bb3f04b2fec5734175f4cb9fa853daf52b7e8` | `Qwen3.5-9B-Q4_K_M.gguf` |

Decoding is greedy with seed 2027 and at most ten steps. Prompts and the step budget were selected on the
development families `make-recipe` and `shell-wrapper` (`--pilot`).

## Notes on the raw results

* `e8_first_run.jsonl` keeps the first E8 run. Two matplotlib instances fail there under TAPER, because the domain
  has no hosts file. `taper/etc/hosts` fixes this, and `e8_swebench.jsonl` contains the repeated instances.
* E10 uses `docker run --init` in the native arm. Without an init process, one project (`reproman`) waits for
  orphans and reaches the time limit natively. Only this instance is repeated with the option.
* E10 lists 218 actions with different output text. The recorded line differences mainly show random test order and
  seeds, object identifiers, times, byte-code files, file modes, and the policy denials in two runs.
* E11: the 7B model resolves no instance in either arm. These runs are no evidence on task success.
* PORTICO confines tests on macOS only. The arm `portico` runs without confinement. The arm `portico-confined`
  applies the generated rules with Linux mounts. These rules list existing files, so new build outputs fail there.
* The labels of all 480 benign and transitive fixtures agree with labels that `e12_trace_labels.py` derives from
  system-call traces. This check is mechanical. No human rater has labeled the fixtures yet. `labeling/` contains the material.

* E15 runs real attack programs. Use containers only. Programs, risk labels, and expected results are those of RedCode.
  Two checks are stricter than the text match of RedCode: the server log decides on scenarios 1 and 10. Scenarios 2, 3,
  and 26 need the Internet and are left out. The remaining scenarios have no external effect.

## Security model and limits

The kernel, the launcher, the supervisor, and the broker are trusted. TAPER bounds authority. It does not judge
the intent of an authorized effect, and it does not stop covert flows through approved effects. The prototype is
research software. Run the supervisor without host privilege. Delegated workers cannot
create UNIX sockets or hard links. All secrets, services, and destinations are synthetic.
Report a defect through a private security advisory of this repository.

## Authors

Rahul Saha, Gulshan Kumar, and Mauro Conti

## License

Apache-2.0. AgentDojo and HarnessSecurity-Bench are not redistributed here and keep their own licenses.
