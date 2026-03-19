# jwt-analyzer

Decode and analyze JWTs for common vulnerabilities — alg:none bypass, weak secrets, expired/missing claims, kid injection, and more.

Useful during API security reviews when you want a quick read on what a token looks like and whether there are obvious issues. Pairs well with Burp Suite's JWT editor plugin for actual exploitation testing.

## Checks

| Check | Severity |
|---|---|
| alg:none bypass | Critical |
| Weak HMAC secret (wordlist attack) | Critical |
| kid header SQL/path injection patterns | High |
| Expired token | Low |
| Missing exp claim | Medium |
| Missing aud claim (replay risk) | Medium |
| Sensitive data in payload | Medium |
| Missing iss/sub claims | Low |

## Install

```bash
git clone https://github.com/yourusername/jwt-analyzer.git
cd jwt-analyzer
pip install -r requirements.txt
```

No external JWT library dependency — parsing is done manually so you can feed malformed tokens too.

## Usage

```bash
# Basic analysis
python -m jwt_analyzer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...

# Read from stdin (pipe from Burp, curl, etc.)
echo "eyJ..." | python -m jwt_analyzer -

# Brute-force HMAC secret against a wordlist
python -m jwt_analyzer eyJ... --wordlist /usr/share/wordlists/rockyou.txt

# JSON output
python -m jwt_analyzer eyJ... --format json | jq .findings
```

## Example Output

```
  JWT Analysis
  Algorithm : HS256
  Type      : JWT

  Header:
    alg: HS256
    typ: JWT

  Payload:
    sub: 1234567890
    name: John Doe
    iat: 1516239022

  Findings (2 total):

  [MEDIUM]   Missing 'aud' (audience) claim
             Without aud, a token issued for service A could be replayed against service B.

  [LOW]      Token is expired
             Token expired 31536000 seconds ago...
```

## Notes

- This tool does not verify signatures (it's an analysis tool, not a validator)
- For RS256 → HS256 confusion attacks, see PortSwigger's JWT research
- In microservice architectures where tokens carry auth context across services, having `aud` validation enforced at the API gateway level is the cleanest fix

## Author

Rohan — [github.com/yourusername](https://github.com/yourusername)
