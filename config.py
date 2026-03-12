# NVD allows 5 req/30s without key, 50 with key. We stay under that.
NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
RATE_LIMIT_DELAY = 6.5
API_KEY_ENV = "NVD_API_KEY"
