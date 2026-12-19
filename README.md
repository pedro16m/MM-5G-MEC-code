# MM-5G-MEC

Code for the dataset described in *A Flow-Level Intrusion Detection Dataset for Attacks Against Multi-access Edge Computing Servers in Beyond 5G Networks*.

Dataset: https://doi.org/10.5281/zenodo.24841933

## pipeline

From packet captures to labeled flows. Needs `argus`, `ra` (argus-clients), `editcap`, `mergecap`, `tcprewrite` and Python 3.

- `ddos.sh` builds a DDoS capture from a single-source capture.
- `build_flows.sh` extracts and labels the flows of every pcap in the current folder. The label comes from the file name (`syn_flood_001.pcap`, `ddos_http_flood.pcap`, `beaconing_01.pcap`, ...).

The addresses used for labeling are in `config.sh`. The defaults match the published pcaps.

## evaluation

Python 3.13, with the packages in `requirements.txt`. Put `MM-5G-MEC.csv` in the `evaluation` folder and run:

1. `01_features.ipynb` builds the feature table (`features.pkl`).
2. `02_validation.ipynb` gives the results of the paper (seeds 0 to 4).
