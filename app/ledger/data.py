"""Deterministic fake customer data. Everything here is synthetic (example.* domains, 555 numbers)."""
import hashlib
import random

FIRST = ["Avery", "Jordan", "Riley", "Casey", "Morgan", "Taylor", "Quinn", "Harper", "Rowan", "Elliot",
         "Dakota", "Skyler", "Reese", "Parker", "Emerson", "Finley", "Hayden", "Kendall", "Logan", "Sawyer",
         "Marisol", "Tomasz", "Ingrid", "Kwame", "Priya", "Mateo", "Yuki", "Oluwaseun", "Annika", "Rafael"]
LAST = ["Abbott", "Barlow", "Castellanos", "Delgado", "Eriksen", "Fairbanks", "Garrow", "Hollis", "Iverson",
        "Jaramillo", "Kowalczyk", "Lindqvist", "Mbeki", "Nakamura", "Okafor", "Pellegrini", "Quintero",
        "Rasmussen", "Sandoval", "Thorne", "Ueda", "Valdez", "Whitlock", "Xiong", "Yilmaz", "Zielinski"]
COMPANY_A = ["Northwind", "Fabrikam", "Tailspin", "Wingtip", "Litware", "Proseware", "Adatum", "Woodgrove",
             "Lamna", "Trey", "Fourth Coffee", "Alpine Ski", "Bellows", "Coho", "Margie's", "Relecloud"]
COMPANY_B = ["Traders", "Holdings", "Logistics", "Outfitters", "Health", "Analytics", "Foods", "Partners",
             "Systems", "Supply", "Studios", "Freight", "Labs", "Energy"]
CITIES = [("Seattle", "WA"), ("Austin", "TX"), ("Denver", "CO"), ("Raleigh", "NC"), ("Columbus", "OH"),
          ("Portland", "OR"), ("Madison", "WI"), ("Tampa", "FL"), ("Boise", "ID"), ("Omaha", "NE"),
          ("Phoenix", "AZ"), ("Albany", "NY"), ("Richmond", "VA"), ("Tucson", "AZ"), ("Spokane", "WA")]
TIERS = ["Starter", "Growth", "Business", "Enterprise"]
STATUS = ["active", "active", "active", "past_due", "trial", "churned"]
NOTE_BITS = [
    "Renewal discussion scheduled with procurement; legal review of the updated DPA is pending.",
    "Requested consolidated invoicing across three subsidiaries starting next quarter.",
    "Primary contact changed after reorganisation; billing address confirmed by phone.",
    "Credit limit increase approved by finance subject to two consecutive on-time payments.",
    "Migrated from legacy ledger in batch 4; opening balances reconciled against the trial balance.",
    "Asked for net-45 terms; currently on net-30 with early payment discount of 1.5%.",
    "Tax exemption certificate on file, expires end of fiscal year; reminder set for renewal.",
    "Disputed two line items on the March statement; resolved with partial credit memo.",
    "Uses purchase orders for all orders above the approval threshold; PO numbers mandatory.",
    "Seasonal volume spikes in Q4; account manager to review payment plan before peak.",
]


def _rng(*parts) -> random.Random:
    seed = int(hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:16], 16)
    return random.Random(seed)


def customer(seed: str, index: int, ref: str, long_notes: bool = False) -> dict:
    r = _rng(seed, index)
    first, last = r.choice(FIRST), r.choice(LAST)
    city, state = r.choice(CITIES)
    company = f"{r.choice(COMPANY_A)} {r.choice(COMPANY_B)}"
    tag = ref.split("-")[-1].lower()[:6]
    notes = " ".join(r.sample(NOTE_BITS, 4 if long_notes else 1))
    return {
        "id": f"cus_{index:06d}",
        "account_ref": f"{ref}-{index:06d}",
        "name": f"{first} {last}",
        "company": company,
        "email": f"{first.lower()}.{last.lower()}.{tag}@example.com",
        "phone": f"+1-{r.randint(201, 989)}-555-{r.randint(100, 199):04d}",
        "city": city,
        "state": state,
        "tier": r.choice(TIERS),
        "status": r.choice(STATUS),
        "balance_usd": round(r.uniform(-2500, 48000), 2),
        "credit_limit_usd": r.choice([5000, 10000, 25000, 50000, 100000]),
        "created_at": f"20{r.randint(18, 25)}-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}",
        "notes": notes,
    }


def page(seed: str, ref: str, start: int, count: int, long_notes: bool = False) -> list[dict]:
    return [customer(seed, i, ref, long_notes) for i in range(start, start + count)]


CSV_FIELDS = ["id", "account_ref", "name", "company", "email", "phone", "city", "state", "tier", "status",
              "balance_usd", "credit_limit_usd", "created_at", "notes"]


def to_csv(rows: list[dict]) -> str:
    import csv
    import io
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()
