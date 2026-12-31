# Development and Evaluation of an AI SOC Platform for Network Threat Detection and Alert Prioritisation

The platform reads local Zeek connection logs and presents an hourly queue for a security analyst. Import a capture, open a case, inspect the score and save a review decision. Training, inference, storage and dashboard hosting run on the same computer. The project uses Python, scikit-learn, SQLite and Streamlit without paid services.

[Open the public read-only case review](https://soc-case-review-network-threats.waxypassionflower6.chatgpt.site/)

## Reproduce the recorded-data evaluation

The main launcher opens the recorded study database and loads the frozen logistic regression model. **Start-Platform.cmd** runs locally on Windows. A new Python environment may require internet access for package installation.

The evaluated study lives in `run/recorded-study`. See [Evaluation findings](EVALUATION.md) and the [recorded results](evidence/) for results from the completed study. On a fresh checkout, reproduce the study before starting the local dashboard. From Command Prompt, use `Start-Platform.cmd` once the database exists. The model, protocol and aggregate JSON reports contain no raw log rows. Keep source data and the local database out of a public repository.

To recreate the experiment, download `bro/conn.log.labeled` for each IoT-23 recording below from the [CTU capture directory](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/). Save each text log as its capture name followed by `.log`. The Somfy file is under `CTU-Honeypot-Capture-7-1/Somfy-01/bro/`. Download the [pinned TON_IoT network CSV](https://huggingface.co/datasets/codymlewis/TON_IoT_network/resolve/ed5bc29125a5d057be27b8b251ec3170adaa9cf4/train_test_network.csv) separately.

| Partition | IoT-23 recordings |
|---|---|
| Train | CTU-IoT-Malware-Capture-20-1, CTU-IoT-Malware-Capture-21-1, CTU-IoT-Malware-Capture-42-1, CTU-Honeypot-Capture-4-1 |
| Validation | CTU-IoT-Malware-Capture-44-1, CTU-IoT-Malware-Capture-8-1, CTU-Honeypot-Capture-5-1 |
| Holdout | CTU-IoT-Malware-Capture-3-1, CTU-IoT-Malware-Capture-34-1, CTU-Honeypot-Capture-7-1 |

```powershell
.\.venv\Scripts\python.exe study.py freeze --iot23-dir path/to/zeek-logs --output run/repeat-study
.\.venv\Scripts\python.exe study.py holdout --iot23-dir path/to/zeek-logs --toniot path/to/train_test_network.csv --output run/repeat-study
```

These commands require a new output directory. The first stage reads training and validation only. The second verifies the model and protocol, checks for flow observations repeated across the holdout and development partitions, scores both holdouts and creates a SQLite case database from the recorded IoT-23 flows. The timestamp-free TON_IoT CSV supports flow classification. The time-based analyst queue uses Zeek connection logs.

## How it works

| Function | Implementation |
|---|---|
| Collect security logs | Import Zeek TSV or JSON Lines exports. Validate records, reject malformed rows and deduplicate on capture and connection UID. Store local pseudonyms for the two addresses, with source file and line for traceability. |
| Detect suspicious activity | Logistic regression scores duration, directional packet counts and connection state. A flow is flagged when its score reaches the validation threshold or a rule detects an unanswered (S0) or rejected (REJ) connection. |
| Assign risk scores | Multiply the model score by 80 and add up to 20 points for destination asset criticality. Unknown assets receive 10 points. This score represents review priority. |
| Prioritise alerts | Group flows from the same capture and source in five-minute windows using the flow completion time. A case enters the queue if at least one flow is flagged. Rank cases by the highest flagged flow score for the selected method. Analyst decisions are appended to the SQLite history. |

## Run an experiment

The PowerShell examples below use the local environment. Use a new output path for each experiment.

```powershell
.\.venv\Scripts\python.exe lab.py train --train training=path/to/train.log --validation validation=path/to/validation.log --output run/study/model.json
.\.venv\Scripts\python.exe lab.py evaluate --capture holdout=path/to/holdout.log --model run/study/model.json --output run/study/holdout-report.json
.\.venv\Scripts\python.exe lab.py import --capture lab01=path/to/conn.log --model run/study/model.json --db run/study/cases.sqlite3
```

Repeat `--train`, `--validation` or the evaluation `--capture` argument for more recordings. Assign entire captures to one partition. Train and validation each require both classes. The evaluation checks for reuse of capture names and identical files. It cannot detect every repackaged or partially overlapping holdout export. Record the original capture IDs before splitting the corpus.

Use `--assets` with a local CSV containing `address,criticality` to assign destination tiers of 0, 0.5 or 1 before opening the holdout. Use the same inventory when replaying and evaluating. Omit the option to assign neutral importance to all destinations.

The evaluator measures flow-level accuracy, precision, recall, F1 and false-positive rate. It also ranks an identical candidate pool three ways and reports mean precision at ten, results for competitive hours with more than ten candidates, and a five-case sensitivity check. Positive groups without a candidate count toward missed cases. Reference labels are matched after the rankings have been produced. The operational database does not store ground-truth labels.

To open a study database in the dashboard, set `SOC_DB` and `SOC_MODEL` to the paths above before running `.\.venv\Scripts\python.exe -m streamlit run dashboard.py`. Set `SOC_ASSETS` when that database was created with an inventory. Use a separate database when switching the model or inventory.

## Operating scope

Use the dashboard locally for a single analyst. The public datasets are benchmark captures. The measured results do not establish performance on a production SOC queue.

[Zeek connection log fields](https://docs.zeek.org/en/current/reference/logs/conn.html)  
[IoT-23 dataset](https://www.stratosphereips.org/datasets-iot23)

