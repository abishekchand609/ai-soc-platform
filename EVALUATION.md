# Recorded-data evaluation of the AI SOC platform

## Model and test design

The platform uses scikit-learn to train a regularised logistic regression model. It scores a connection using its duration, packet counts in both directions and connection state. The study used 11,373 flows from four IoT-23 recordings for training, followed by 12,014 flows from three separate recordings for validation. Validation selected a regularisation value of C = 10 and a score threshold of 0.01375. Its false-positive rate was 3.32% and its malicious-flow recall was 25.12%. The threshold and protocol were frozen before scoring the holdout files. No identical flow observations were found across the development and IoT-23 holdout partitions. The input hashes and capture assignments are stored with the model and protocol.

The held-out IoT-23 recordings contained 179,378 flows, of which 172,789 were labelled malicious. The external TON_IoT CSV contained 211,043 flows, of which 161,043 were labelled malicious. Both sources come from research testbeds. Their class balance and traffic patterns can differ considerably from a live SOC (Garcia, Parmisano and Erquiaga, 2020; Moustafa, 2021).

## Does the AI improve the review order?

For each UTC hour, all methods ranked the same candidate cases. A case was positive if any flow in its source and five-minute group was labelled malicious. The first ten positions were compared across the 60 IoT-23 hours with at least ten candidates. Of those hours, 59 contained more than ten candidates.

| Ranking method | Mean precision at 10 | Positive groups missed across all hours |
|---|---:|---:|
| Fixed connection-state rules | 80.67% | 97 |
| Logistic regression score | 81.50% | 92 |
| Model and equal asset tiers | 81.50% | 92 |
| Model and simulated unequal asset tiers | 80.50% | 98 |

The model improved precision at ten by **0.83 percentage points**, below the proposal's target of 10 percentage points. Across the 59 competitive hours, precision was 81.69% for rules and 82.54% for the model. The five additional positive groups identified by model ranking came from capture 34-1. In capture 3-1 both methods achieved 100% precision at ten, which left no room for a gain in that measure. The holdout contains three recordings, so the 60 hourly observations provide limited independent evidence.

The public logs do not give the operational importance of assets. Equal tiers form the primary comparison. A second run assigned tiers using a fixed, label-independent hash as a sensitivity check. It shows that applying unequal weights can change the outcome. It cannot estimate the value of actual business asset information.

## Can the model detect suspicious flows across datasets?

These figures use the frozen threshold. Combined detection flags a flow when the model or a rule triggers. Classification works at flow level. The ranking table above works at case level.

| Dataset and detector | Accuracy | Precision | Recall | F1 | False-positive rate |
|---|---:|---:|---:|---:|---:|
| IoT-23, rules | 85.87% | 97.75% | 87.34% | 92.25% | 52.72% |
| IoT-23, model | 44.92% | 96.94% | 44.22% | 60.73% | 36.65% |
| IoT-23, combined | 86.47% | 97.76% | 87.98% | 92.61% | 52.97% |
| TON_IoT, rules | 39.86% | 67.63% | 40.65% | 50.78% | 62.66% |
| TON_IoT, model | 40.59% | 68.51% | 40.97% | 51.27% | 60.64% |
| TON_IoT, combined | 39.99% | 67.55% | 41.10% | 51.11% | 63.58% |

The model's false-positive rate rose from 3.32% on validation to 36.65% on IoT-23 holdout and 60.64% on TON_IoT. In the external sample it flagged 30,321 of 50,000 benign flows. The current model gives an analyst evidence for ordering a queue, but these rates limit its use as a stand-alone detector. The TON_IoT network CSV has no timestamps. The external test therefore measures classification only and can make no claim about hourly ordering.

## Reproducibility

The [IoT-23 summary](evidence/iot23-summary.json) and [TON_IoT results](evidence/toniot.json) include confusion counts, dataset checksums and the per-capture breakdown where available. The [protocol](evidence/protocol.json) records the source version and frozen settings. A reproduced run writes the hourly results to the local study folder. The [project guide](README.md) explains how to reproduce the study with the public data files.

## References

Garcia, S., Parmisano, A. and Erquiaga, M.J. (2020) *IoT-23: A labeled dataset with malicious and benign IoT network traffic*. Version 1.0.0. Zenodo. Available at [https://doi.org/10.5281/zenodo.4743746](https://doi.org/10.5281/zenodo.4743746).

Moustafa, N. (2021) ‘A new distributed architecture for evaluating AI-based security systems at the edge: Network TON_IoT datasets’, *Sustainable Cities and Society*, 72, 102994. Available at [https://doi.org/10.1016/j.scs.2021.102994](https://doi.org/10.1016/j.scs.2021.102994).

Lewis, C.M. (n.d.) *TON_IoT network*. Mirror of the UNSW network benchmark CSV, revision ed5bc29. Available at [Hugging Face](https://huggingface.co/datasets/codymlewis/TON_IoT_network/tree/ed5bc29125a5d057be27b8b251ec3170adaa9cf4).


