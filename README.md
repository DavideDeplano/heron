# heron

heron is a phishing triage tool. It reads `.eml` files, checks each email
for phishing indicators and gives a verdict (`benign`, `suspicious` or
`phishing`) with a score.

## How to run it

From the repository folder:

    PYTHONPATH=src python3 -m heron data/samples

The path can be a folder of `.eml` files or a single file:

    PYTHONPATH=src python3 -m heron data/samples/prize-scam.eml

Add `--json` for machine-readable output, or `--help` to see all the options.