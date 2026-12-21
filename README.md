# Pluto

## Overview

*Pluto* is a Memento router for reconstructing the history of websites. Count the witnesses across web archives. It supports research into URI lifespan, link rot, content change and web persistence, querying the live web and the [web-archive.txt registry](https://github.com/overbrowsing/web-archive.txt#registry) and corroborating findings rather than trusting any single web archive.

*Pluto* uses a model, based on manifest-informed Memento routing with response verification, to predict which web archives are likely to hold each URI and query only those. The model comes trained and keeps learning from your runs. Built for HPC-scale longitudinal research, it supports checkpointing, job sharding, per web archive rate limiting and Parquet output. Findings stand on more than one witness: *testis unus, testis nullus* (one witness is no witness).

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

![Pluto running in a terminal](assets/media/images/cli.gif)

   1. Fetch all web archives from the [web-archive.txt registry](https://github.com/overbrowsing/web-archive.txt#registry):

      ```bash
      python pluto.py fetch-archives
      ```

      List all supported web archives and their IDs:

      ```bash
      python pluto.py list-archives
      ```

   2. Run Pluto on a URI list in `input/` (`.txt`, `.csv`, `.tsv`, `.json`, `.xml` sitemap or CDX, optionally gzipped), or on a domain with `--input example.com`:

      ```bash
      python pluto.py run

      # Flags

      --input <path|domain>           # a domain, e.g. example.com, or a URI list file/folder; default: input/
      --output <path>                 # output directory; default: output/, e.g. path/to/folder/
      --scope <root|hosts|deep|all>   # what to discover for a domain, or filter for a file/folder; default: all = root+hosts+deep
      --changes                       # fetch full capture histories and hash live web pages to detect content changes by digest; default: first and last capture only
      --witnesses <ids>               # web archives to query (default: routed), e.g. live_web,ia,arq
      --period <yyyy-yyyy>            # skip web archives whose coverage misses this period, e.g. 2016-2020
      --min-witnesses <n>             # witnesses needed to stop early (default: 2; off with --changes unless set explicitly)
      --retry                         # re-attempt witnesses that failed for good last run; pair with --witnesses to retry just one, e.g. --witnesses live_web --retry
      --workers <n>                   # concurrent workers, e.g. 30
      --shard <i>/<n>                 # HPC job shard, e.g. 2/8
      -v                              # stream logs to the terminal; goes before the command, e.g. python pluto.py -v run
      ```

> [!TIP]
> Stopped partway, or did it crash? Just run the same command again to pick up where you left off.

   3. Classify:

      ```bash
      python pluto.py classify

      # Flags

      --corroboration <n>   # witnesses that must report a URI inaccessible to score it S3 (default: 2)
      ```

      Classify writes the results (see below) and assigns every URI one of five states (S0-S4):

      | State  | Definition                                                                                       |
      |--------|--------------------------------------------------------------------------------------------------|
      | **S0** | Resolves on the live web; no content change detected, or too few observations to test for change |
      | **S1** | Resolves; content has changed, but size is comparable                                            |
      | **S2** | Resolves; content has changed and size differs by more than half, consistent with replacement    |
      | **S3** | Does not resolve; at least two witnesses (the default threshold) report it inaccessible          |
      | **S4** | Does not resolve; too few witnesses report it inaccessible to confirm disappearance              |

## Results

`classify` writes the results as Parquet files, one per table:

```bash
output/
├── captures.parquet       # one row per archived capture
├── events.parquet         # one row per state or content-change event
├── observations.parquet   # one row per query without captures: live-web checks, and empty or failed web archive answers
├── summary.parquet        # one row per URI with its state (the table above)
├── urls.parquet           # one row per URI in the study
└── .pluto/                # working files for resuming a run, and pluto.log
```

## Credits

Developed by [Overbrowsing](https://overbrowsing.com) at the [Institute for Design Informatics, The University of Edinburgh](https://designinformatics.org).

## Citing

If you use, implement, or reference this project, please cite it as '*Pluto*' and include clear attribution in publications, software, or documentation where appropriate.

A publication related to this project is forthcoming. Please cite as:

> Mahoney, D. (forthcoming). Manifest-informed Memento routing with response verification.

## Licenses

*Pluto* is licensed under [Apache 2.0](https://tldrlegal.com/license/apache-license-2-0-apache-2-0). For full licensing details, see the [LICENSE](/LICENSE) file.