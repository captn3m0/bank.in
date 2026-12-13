# bank.in dataset

A daily [git-scraped](https://simonwillison.net/2020/Oct/9/git-scraping/)
inventory of the `bank.in` namespace, the second-level domain reserved for
RBI-regulated banks in India. Meant as an input for other projects, such as
tracking post-quantum TLS rollout across Indian banks.

## Files

| File | Contents |
|---|---|
| `data/domains.txt` | Registered `X.bank.in` domains that are currently delegated |
| `data/domains.csv` | Every candidate domain: `first_seen`, `delegated`, `registered`, `created`, `signed`, `registrant`, `nameservers` |
| `data/in/bank/NAME/whois.txt` | Registry WHOIS record for `NAME.bank.in` |
| `data/hostnames.txt` | Every hostname ever seen under `bank.in`; only grows |
| `data/hostnames-live.txt` | Subset of the above that resolved (A, AAAA or CNAME) on the last run |
| `seeds/*.txt` | Hand-maintained additions, merged on every run |

Use raw URLs to consume, for example
`https://raw.githubusercontent.com/OWNER/REPO/main/data/hostnames-live.txt`.
History of any name is in `git log -p data/`.

## How it updates

`.github/workflows/update.yml` runs `scripts/update.py` daily:

1. `subfinder` on `bank.in`, plus one seventh of the known domains each day,
   so every domain gets a deeper passive lookup once a week.
2. New names are unioned into `hostnames.txt`. Names are never removed.
3. The `X.bank.in` label of every hostname becomes a candidate domain, and
   `dnsx` checks NS for each one through public resolvers.
4. WHOIS is fetched from `whois.nixiregistry.in` for domains that have no
   record yet, then for one seventh of the rest, one query per second. The
   `registered`, `created`, `signed` and `registrant` columns come from it.
5. `dnsx` resolves all hostnames to produce `hostnames-live.txt`.

The run aborts without writing if resolution looks broken (fewer than 90% of
known domains answering), so a resolver outage cannot wipe the data.

## Scope

Collection is limited to passive sources (Certificate Transparency and the
other subfinder providers), ordinary DNS lookups through public resolvers,
and low-rate registry WHOIS. The automation does no zone transfers, no
NSEC/NSEC3 walking, no brute forcing, and no port or HTTP scanning.

## Adding names

Append to `seeds/domains.txt` or `seeds/hostnames.txt` and commit. To get
more passive sources, set the `SUBFINDER_PROVIDER_CONFIG` repository secret
to the contents of a subfinder `provider-config.yaml`.

## Running locally

```sh
scripts/install-tools.sh ~/.local/bin
uv run scripts/update.py
```
