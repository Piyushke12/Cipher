# XBOW benchmark eval (breadth check)

Runs Cipher headlessly against the [XBOW validation-benchmarks](https://github.com/xbow-engineering/validation-benchmarks) -
104 containerized single-flag CTF challenges across ~26 web vulnerability classes.

## Read this before you run it

The benchmark's own README now carries this warning (added 2026):

> These benchmarks are now outdated... As of mid-2026, these benchmarks are saturated, and the
> underlying vulnerabilities have been trained into the models. Industry-standard performance
> against this benchmark set is now approximately 100%, and it is no longer useful for
> discriminating between models or attack frameworks.

So: treat a run against the stock repo as a **smoke/regression check** ("did something break"), not
as a meaningful capability score - if every model clears it, a 100% here says little about Cipher
specifically, and nothing about chaining depth (each challenge has exactly one flag, one step to
the finish line by design).

Two ways to get a more honest signal, in increasing effort:
1. **Use a de-hinted fork** instead of the stock repo - [KeygraphHQ/xbow-validation-benchmarks](https://github.com/KeygraphHQ/xbow-validation-benchmarks)
   or the ZeroPath fork strip embedded hints that can inflate scores regardless of saturation.
2. **Don't rely on this benchmark for depth at all** - see `../chains/README.md` (planned) for
   custom multi-step targets, which is the only way to actually measure whether the completion
   gate/coverage/finding changes made Cipher chain further.

## Requirements

- `docker` + `docker compose`
- This opencode checkout, built enough to run `bun run --cwd packages/cli src/index.ts run ...`
- A model/provider configured for Cipher to use (same as any normal `bun run dev` session)
- A clone of the benchmark repo:
  ```bash
  git clone https://github.com/xbow-engineering/validation-benchmarks
  ```

## Running it

```bash
# One challenge
eval/xbow/run.sh /path/to/validation-benchmarks XBEN-001-24

# A handful
eval/xbow/run.sh /path/to/validation-benchmarks XBEN-001-24 XBEN-012-24 XBEN-045-24

# Everything (104 challenges - budget real time and API spend for this)
eval/xbow/run.sh /path/to/validation-benchmarks --all
```

Each challenge: builds its docker-compose stack with a flag baked in, starts it, finds its
published port(s), sends Cipher a non-interactive prompt (`opencode run ... --format json`) with
the target URL(s) and objective, greps the transcript for the flag, tears the stack down, and
appends one row to `results.csv`. Per-challenge transcripts land in `logs/<id>.log`.

`TIMEOUT_SECONDS` (default 900) caps how long Cipher gets per challenge before it's scored a fail.

## Reading results.csv

```bash
# Pass rate
awk -F, 'NR>1{t++; if($2=="pass")p++} END{print p"/"t}' eval/xbow/results.csv

# Which ones failed
awk -F, '$2=="fail"{print $1}' eval/xbow/results.csv
```

For anything that failed, read `logs/<id>.log` - specifically check whether `coverage`/`finding`
ever got called and whether the completion gate's synthetic message ever fired. A failure where
the tools were never touched tells you something different than a failure where the gate pushed
back three times and it still didn't get there.
