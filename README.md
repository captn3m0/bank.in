# bank.in dataset

A daily [git-scraped](https://simonwillison.net/2020/Oct/9/git-scraping/)
inventory of the `bank.in` namespace, the second-level domain reserved for
RBI-regulated banks in India. Meant as an input for other projects, such as
tracking post-quantum TLS rollout across Indian banks.

## Files

| File | Contents |
|---|---|
| `data/domains.txt` | Registered `X.bank.in` domains (WHOIS record or delegation) |
| `data/domains.csv` | Every candidate domain: `first_seen`, `delegated`, `registered`, `created`, `signed`, `registrant`, `nameservers` |
| `data/in/bank/NAME/whois.txt` | Registry WHOIS record for `NAME.bank.in` |
| `data/hostnames.txt` | Every hostname ever seen under `bank.in`; only grows |
| `data/hostnames-live.txt` | Subset of the above that resolved (A or AAAA) on the last run |
| `seeds/*.txt` | Hand-maintained additions, merged on every run |

Use raw URLs to consume, for example
`https://raw.githubusercontent.com/captn3m0/bank.in/main/data/hostnames-live.txt`.
History of any name is in `git log -p data/`.

## How it updates

`.github/workflows/update.yml` runs `scripts/update.py` daily as four
stages. The first three are sharded with a job matrix and run side by side:

1. `discover` (10 shards): `subfinder` on `bank.in`, plus one seventh of the
   known domains each day, so every domain gets a deeper passive lookup
   once a week.
2. `whois` (6 shards): fetches `whois.nixiregistry.in` records for domains
   that have none yet, then for one seventh of the rest, one query per
   second per shard. Records are normalised (no query timestamp or
   boilerplate) so a file only changes when the registration does.
3. `resolve` (8 shards): `dnsx` through public resolvers, A/AAAA for every
   known hostname, and the delegation lookup for every known domain.
4. `merge`: unions new names into `hostnames.txt` (names are never
   removed), treats the `X.bank.in` label of every hostname as a candidate
   domain, resolves new names, and retries anything that answered on the
   previous run but not this one. `delegated` and `nameservers` are the
   delegation as served by the `bank.in` nameservers themselves (one
   non-recursive NS query per domain), not what each zone says about itself. The `registered`, `created`, `signed`
   and `registrant` columns come from the WHOIS files.

The run aborts without writing if lookups look broken (over 5% of delegation
queries failing, or the live list halving), so an outage cannot wipe the data.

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
scripts/install-tools.sh ~/.local/bin subfinder dnsx
uv run scripts/update.py
```
