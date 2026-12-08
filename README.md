# Pluto ♇

## Overview

*Pluto* is a research tool for reconstructing the history of websites as recorded by web archives. It supports research into URL lifespan, link rot, content change and web persistence by querying the live web and the web archives in our [web-archive.txt registry](https://github.com/overbrowsing/web-archive.txt#registry). Findings are corroborated across web archives rather than taken from a single source: *testis unus, testis nullus* (one witness is no witness).

Each URL goes only to the web archives likely to hold it, using manifest-informed Memento routing with response verification (Mahoney, forthcoming). Built for HPC-scale longitudinal research, *Pluto* supports checkpointing, job sharding, per-archive rate limiting and queryable Parquet output.

## Installation

   1. Clone the repository:

      ```bash
      git clone https://github.com/overbrowsing/pluto.git
      cd pluto
      ```

   2. Install Python ([download Python](https://python.org/downloads))

   3. Install dependencies:

      ```bash
      pip install -r requirements.txt
      ```

## Usage

   1. Fetch all web archives from the [web-archive.txt registry](https://github.com/overbrowsing/web-archive.txt#registry):

      ```bash
      python pluto.py fetch-archives
      ```

      List all supported web archives and their IDs:

      ```bash
      python pluto.py list-archives
      ```

   2. Run Pluto:

      ```bash
      python pluto.py run

      # Flags

      --input <path|domain>           # URL list file/folder or URL; default: input/, e.g. path/to/folder/ or example.com
      --output <path>                 # output directory; default: output/, e.g. path/to/folder/
      --scope <root|hosts|deep|all>   # what to discover for a domain, or filter for a file/folder; default: all = root+hosts+deep
      --changes                       # fetch full capture histories to detect content changes by digest; default: first and last capture only
      --witnesses <ids>               # web archives to query (default: routed, see below), e.g. live_web,ia,arq
      --period <yyyy-yyyy>            # skip web archives whose coverage misses this period, e.g. 2016-2020
      --min-witnesses <n>             # witnesses needed to stop early (default: 2; off with --changes unless set explicitly)
      --retry                         # re-attempt witnesses that failed for good last run; pair with --witnesses to retry just one, e.g. --witnesses live_web --retry
      --workers <n>                   # concurrent workers, e.g. 30
      --shard <i>/<n>                 # HPC job shard, e.g. 2/8
      ```

> [!TIP]
> Stopped partway, or did it crash? Just run the same command again to pick up where you left off.

   3. Classify:

      ```bash
      python pluto.py classify
      ```

      Classify assigns every URL one of five states (S0-S4):

      | State  | Definition                                                                                       |
      |--------|--------------------------------------------------------------------------------------------------|
      | **S0** | Resolves on the live web; no content change detected, or too few observations to test for change |
      | **S1** | Resolves; content has changed, but size is comparable                                            |
      | **S2** | Resolves; content has changed and size differs by more than half, consistent with replacement    |
      | **S3** | Does not resolve; at least two witnesses (the default threshold) report it inaccessible          |
      | **S4** | Does not resolve; too few witnesses report it inaccessible to confirm disappearance              |

## Routing

*Pluto* routes each URL only to the web archives likely to hold it (Mahoney, forthcoming):

- **Ranking.** A regularised logistic-regression model per web archive scores the URL from hashed URI features and six declarations in the web archive's web-archive.txt manifest, such as whether the URL is in its declared scope or collected under legal deposit.
- **Thresholds.** A web archive is queried if its score reaches the 5th percentile of held-out scores of its known holdings and its declared coverage overlaps `--period`. Within it, only the collections holding 95% of its holdings are queried.
- **Verification.** An empty response from a likely holder is queried again before it is believed.
- **Learning.** The model comes trained on 16,129 verified answers from 65 web archives (held-out AUC 0.922), and retrains on your own verified answers each time you classify.

## Results

Results are written as Parquet tables. Each batch is saved as a separate `part-*.parquet` file, so runs can be stopped and resumed without rewriting existing data.

```
output/
├── parquet/
│   ├── captures/       # one row per archived capture returned by a witness
│   ├── events/         # one row per detected state or content-change event
│   ├── labels/         # one row per web archive answer, used to train the routing model
│   ├── observations/   # one row per live-web query
│   └── urls/           # one row per URL in the study
├── raw/                # cached raw responses, packed into gzip JSONL segments per witness
├── .gitkeep
├── checkpoints.db
├── router/             # routing model, retrained on your runs
├── pluto.log
└── summary.parquet     # one row per URL, the classify rollup (the table above)
```

## Credits

Developed by [Overbrowsing](https://overbrowsing.com) at the [Institute for Design Informatics, The University of Edinburgh](https://designinformatics.org).

## Citing

If you use, implement, or reference this project, please cite it as '*Pluto*' and include clear attribution in publications, software, or documentation where appropriate.

A publication related to this project is forthcoming. Please cite as:

> Mahoney, D. (forthcoming). Manifest-informed Memento routing with response verification.

## Licenses

*Pluto* is licensed under [Apache 2.0](https://tldrlegal.com/license/apache-license-2-0-apache-2-0). For full licensing details, see the [LICENSE](/LICENSE) file.