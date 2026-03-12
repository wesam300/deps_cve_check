# deps_cve_check

Checks a Python `requirements.txt` against the NVD CVE database. No API key required (rate limit: 5 req/30s). Set `NVD_API_KEY` for 50 req/30s.

## Install

```bash
pip install -r requirements.txt
```

## Usage

```bash
python main.py                          # uses ./requirements.txt
python main.py path/to/requirements.txt
python main.py -j                      # JSON output
python main.py --max 10                 # up to 10 CVEs per package
```

## License

MIT. Use NVD data in line with NIST terms.
