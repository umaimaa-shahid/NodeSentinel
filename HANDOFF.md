# Project Structure

```
NodeSentinel/
├── __pycache__
│   ├── config.cpython-314.pyc
│   ├── engine.cpython-314.pyc
│   ├── jwt_check.cpython-314.pyc
│   └── nosql.cpython-314.pyc
├── demo-app
│   ├── secure
│   │   ├── middleware
│   │   │   ├── auth.js
│   │   │   └── rateLimit.js
│   │   ├── routes
│   │   │   ├── auth.js
│   │   │   ├── products.js
│   │   │   └── users.js
│   │   ├── db.js
│   │   ├── package-lock.json
│   │   ├── package.json
│   │   └── server.js
│   ├── vulnerable
│   │   ├── middleware
│   │   │   └── auth.js
│   │   ├── routes
│   │   │   ├── auth.js
│   │   │   ├── products.js
│   │   │   └── users.js
│   │   ├── db.js
│   │   ├── package-lock.json
│   │   ├── package.json
│   │   └── server.js
│   ├── docker-compose.yml
│   ├── package-lock.json
│   ├── package.json
│   ├── seed.js
│   └── verify.js
├── nodesentinel
│   ├── __pycache__
│   │   └── __init__.cpython-314.pyc
│   ├── modules
│   │   ├── __pycache__
│   │   │   ├── __init__.cpython-314.pyc
│   │   │   ├── adapters.cpython-314.pyc
│   │   │   ├── brute_force.cpython-314.pyc
│   │   │   └── headers.cpython-314.pyc
│   │   ├── __init__.py
│   │   ├── adapters.py
│   │   ├── brute_force.py
│   │   └── headers.py
│   ├── reporter
│   │   ├── __pycache__
│   │   │   ├── __init__.cpython-314.pyc
│   │   │   ├── html_report.cpython-314.pyc
│   │   │   └── json_report.cpython-314.pyc
│   │   ├── __init__.py
│   │   ├── html_report.py
│   │   └── json_report.py
│   └── __init__.py
├── reports
│   ├── evaluation-notes.md
│   └── evaluation.json
├── tests
│   ├── __pycache__
│   │   ├── __init__.cpython-314.pyc
│   │   ├── test_modules.cpython-314.pyc
│   │   └── test_reporters.cpython-314.pyc
│   ├── __init__.py
│   ├── test_modules.py
│   └── test_reporters.py
├── config.py
├── engine.py
├── HANDOFF.md
├── jwt_check.py
├── main.py
├── nosql.py
├── README.md
├── requirements.txt
├── scan-secure.json
├── scan-vulnerable.json
└── test.md
```

# File Contents

## NodeSentinel/config.py

```python
"""Target / scan configuration for NodeSentinel."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlparse

DEFAULT_WEAK_SECRETS = [
    "secret", "password", "123456", "12345678", "admin", "changeme", "jwt",
    "jwt_secret", "jwtsecret", "your-256-bit-secret", "supersecret", "mysecret",
    "key", "test", "default", "letmein", "qwerty", "node", "express", "token",
    "secret123", "password123", "admin123",
]


@dataclass
class Endpoint:
    """An endpoint to probe for NoSQL injection."""
    path: str
    method: str = "POST"
    # Baseline (benign, expected-to-fail) parameters, e.g. login credentials.
    params: Dict[str, str] = field(
        default_factory=lambda: {"username": "nodesentinel", "password": "invalid-pass-123"}
    )
    location: str = "json"  # "json" | "query" | "form"

    @classmethod
    def parse(cls, spec: str) -> "Endpoint":
        """Parse 'METHOD:/path' or just '/path' (defaults to POST, JSON body)."""
        if ":" in spec and not spec.startswith("/"):
            method, path = spec.split(":", 1)
            method = method.upper()
        else:
            method, path = "POST", spec
        location = "query" if method == "GET" else "json"
        return cls(path=path, method=method, location=location)


@dataclass
class ScanConfig:
    target: str
    endpoints: List[Endpoint] = field(default_factory=list)
    timeout: float = 10.0
    verify_tls: bool = True
    headers: Dict[str, str] = field(default_factory=dict)

    # JWT settings
    token: Optional[str] = None            # supply a token directly, or...
    login_path: Optional[str] = None       # ...obtain one by logging in
    login_creds: Dict[str, str] = field(default_factory=dict)
    token_field: str = "token"             # JSON key holding the token in login response
    protected_path: Optional[str] = None   # endpoint that requires auth (for alg:none test)
    auth_header: str = "Authorization"
    auth_scheme: str = "Bearer"
    max_lifetime_seconds: int = 24 * 3600  # longer than this is flagged "excessive"
    wordlist_path: Optional[str] = None    # extra weak-secret candidates, one per line

    def __post_init__(self) -> None:
        parsed = urlparse(self.target)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Invalid target URL: {self.target!r} (need http:// or https://)")
        self.target = self.target.rstrip("/")

    def secret_candidates(self) -> List[str]:
        words = list(DEFAULT_WEAK_SECRETS)
        if self.wordlist_path:
            with open(self.wordlist_path, encoding="utf-8", errors="ignore") as fh:
                words += [ln.strip() for ln in fh if ln.strip()]
        return list(dict.fromkeys(words))

    @classmethod
    def from_file(cls, path: str) -> "ScanConfig":
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        raw["endpoints"] = [Endpoint(**e) for e in raw.get("endpoints", [])]
        return cls(**raw)

```

## NodeSentinel/demo-app/docker-compose.yml

```yaml
services:
  mongodb:
    image: mongo:7
    container_name: nodesentinel-mongo
    ports:
      - "127.0.0.1:27017:27017"
    volumes:
      - nodesentinel_mongo_data:/data/db

volumes:
  nodesentinel_mongo_data:

```

## NodeSentinel/demo-app/package-lock.json

```json
{
  "name": "nodesentinel-demo-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "nodesentinel-demo-app",
      "version": "1.0.0",
      "dependencies": {
        "bcryptjs": "^2.4.3",
        "dotenv": "^16.4.7",
        "mongodb": "^6.12.0"
      }
    },
    "node_modules/@mongodb-js/saslprep": {
      "version": "1.6.3",
      "resolved": "https://registry.npmjs.org/@mongodb-js/saslprep/-/saslprep-1.6.3.tgz",
      "integrity": "sha512-aHGFvT95c82CoQ7hb6qXpz8Hcc5PJb3ZtQ+P01QDBbyQday0mjcrJPeNJOHCgWe0pGX0zKmKP+1mWi/I/BCX9Q==",
      "license": "MIT",
      "dependencies": {
        "sparse-bitfield": "^3.0.3"
      }
    },
    "node_modules/@types/webidl-conversions": {
      "version": "7.0.3",
      "resolved": "https://registry.npmjs.org/@types/webidl-conversions/-/webidl-conversions-7.0.3.tgz",
      "integrity": "sha512-CiJJvcRtIgzadHCYXw7dqEnMNRjhGZlYK05Mj9OyktqV8uVT8fD2BFOB7S1uwBE3Kj2Z+4UyPmFw/Ixgw/LAlA==",
      "license": "MIT"
    },
    "node_modules/@types/whatwg-url": {
      "version": "11.0.5",
      "resolved": "https://registry.npmjs.org/@types/whatwg-url/-/whatwg-url-11.0.5.tgz",
      "integrity": "sha512-coYR071JRaHa+xoEvvYqvnIHaVqaYrLPbsufM9BF63HkwI5Lgmy2QR8Q5K/lYDYo5AK82wOvSOS0UsLTpTG7uQ==",
      "license": "MIT",
      "dependencies": {
        "@types/webidl-conversions": "*"
      }
    },
    "node_modules/bcryptjs": {
      "version": "2.4.3",
      "resolved": "https://registry.npmjs.org/bcryptjs/-/bcryptjs-2.4.3.tgz",
      "integrity": "sha512-V/Hy/X9Vt7f3BbPJEi8BdVFMByHi+jNXrYkW3huaybV/kQ0KJg0Y6PkEMbn+zeT+i+SiKZ/HMqJGIIt4LZDqNQ==",
      "license": "MIT"
    },
    "node_modules/bson": {
      "version": "6.10.4",
      "resolved": "https://registry.npmjs.org/bson/-/bson-6.10.4.tgz",
      "integrity": "sha512-WIsKqkSC0ABoBJuT1LEX+2HEvNmNKKgnTAyd0fL8qzK4SH2i9NXg+t08YtdZp/V9IZ33cxe3iV4yM0qg8lMQng==",
      "license": "Apache-2.0",
      "engines": {
        "node": ">=16.20.1"
      }
    },
    "node_modules/dotenv": {
      "version": "16.6.1",
      "resolved": "https://registry.npmjs.org/dotenv/-/dotenv-16.6.1.tgz",
      "integrity": "sha512-uBq4egWHTcTt33a72vpSG0z3HnPuIl6NqYcTrKEg2azoEyl2hpW0zqlxysq2pK9HlDIHyHyakeYaYnSAwd8bow==",
      "license": "BSD-2-Clause",
      "engines": {
        "node": ">=12"
      },
      "funding": {
        "url": "https://dotenvx.com"
      }
    },
    "node_modules/memory-pager": {
      "version": "1.5.0",
      "resolved": "https://registry.npmjs.org/memory-pager/-/memory-pager-1.5.0.tgz",
      "integrity": "sha512-ZS4Bp4r/Zoeq6+NLJpP+0Zzm0pR8whtGPf1XExKLJBAczGMnSi3It14OiNCStjQjM6NU1okjQGSxgEZN8eBYKg==",
      "license": "MIT"
    },
    "node_modules/mongodb": {
      "version": "6.22.0",
      "resolved": "https://registry.npmjs.org/mongodb/-/mongodb-6.22.0.tgz",
      "integrity": "sha512-k9YPpPXZEVyT4kjglCen99LCDToxzM+R89x3cMp8kSWb1gnXDvrsEJQh3FQ4t4jS9+ZA4yBOojHNS1oAB5qwQg==",
      "license": "Apache-2.0",
      "dependencies": {
        "@mongodb-js/saslprep": "^1.3.0",
        "bson": "^6.10.4",
        "mongodb-connection-string-url": "^3.0.2"
      },
      "engines": {
        "node": ">=16.20.1"
      },
      "peerDependencies": {
        "@aws-sdk/credential-providers": "^3.188.0",
        "@mongodb-js/zstd": "^1.1.0 || ^2.0.0",
        "gcp-metadata": "^5.2.0",
        "kerberos": "^2.0.1",
        "mongodb-client-encryption": ">=6.0.0 <7",
        "snappy": "^7.3.2",
        "socks": "^2.7.1"
      },
      "peerDependenciesMeta": {
        "@aws-sdk/credential-providers": {
          "optional": true
        },
        "@mongodb-js/zstd": {
          "optional": true
        },
        "gcp-metadata": {
          "optional": true
        },
        "kerberos": {
          "optional": true
        },
        "mongodb-client-encryption": {
          "optional": true
        },
        "snappy": {
          "optional": true
        },
        "socks": {
          "optional": true
        }
      }
    },
    "node_modules/mongodb-connection-string-url": {
      "version": "3.0.2",
      "resolved": "https://registry.npmjs.org/mongodb-connection-string-url/-/mongodb-connection-string-url-3.0.2.tgz",
      "integrity": "sha512-rMO7CGo/9BFwyZABcKAWL8UJwH/Kc2x0g72uhDWzG48URRax5TCIcJ7Rc3RZqffZzO/Gwff/jyKwCU9TN8gehA==",
      "license": "Apache-2.0",
      "dependencies": {
        "@types/whatwg-url": "^11.0.2",
        "whatwg-url": "^14.1.0 || ^13.0.0"
      }
    },
    "node_modules/punycode": {
      "version": "2.3.1",
      "resolved": "https://registry.npmjs.org/punycode/-/punycode-2.3.1.tgz",
      "integrity": "sha512-vYt7UD1U9Wg6138shLtLOvdAu+8DsC/ilFtEVHcH+wydcSpNE20AfSOduf6MkRFahL5FY7X1oU7nKVZFtfq8Fg==",
      "license": "MIT",
      "engines": {
        "node": ">=6"
      }
    },
    "node_modules/sparse-bitfield": {
      "version": "3.0.3",
      "resolved": "https://registry.npmjs.org/sparse-bitfield/-/sparse-bitfield-3.0.3.tgz",
      "integrity": "sha512-kvzhi7vqKTfkh0PZU+2D2PIllw2ymqJKujUcyPMd9Y75Nv4nPbGJZXNhxsgdQab2BmlDct1YnfQCguEvHr7VsQ==",
      "license": "MIT",
      "dependencies": {
        "memory-pager": "^1.0.2"
      }
    },
    "node_modules/tr46": {
      "version": "5.1.1",
      "resolved": "https://registry.npmjs.org/tr46/-/tr46-5.1.1.tgz",
      "integrity": "sha512-hdF5ZgjTqgAntKkklYw0R03MG2x/bSzTtkxmIRw/sTNV8YXsCJ1tfLAX23lhxhHJlEf3CRCOCGGWw3vI3GaSPw==",
      "license": "MIT",
      "dependencies": {
        "punycode": "^2.3.1"
      },
      "engines": {
        "node": ">=18"
      }
    },
    "node_modules/webidl-conversions": {
      "version": "7.0.0",
      "resolved": "https://registry.npmjs.org/webidl-conversions/-/webidl-conversions-7.0.0.tgz",
      "integrity": "sha512-VwddBukDzu71offAQR975unBIGqfKZpM+8ZX6ySk8nYhVoo5CYaZyzt3YBvYtRtO+aoGlqxPg/B87NGVZ/fu6g==",
      "license": "BSD-2-Clause",
      "engines": {
        "node": ">=12"
      }
    },
    "node_modules/whatwg-url": {
      "version": "14.2.0",
      "resolved": "https://registry.npmjs.org/whatwg-url/-/whatwg-url-14.2.0.tgz",
      "integrity": "sha512-De72GdQZzNTUBBChsXueQUnPKDkg/5A5zp7pFDuQAj5UFoENpiACU0wlCvzpAGnTkj++ihpKwKyYewn/XNUbKw==",
      "license": "MIT",
      "dependencies": {
        "tr46": "^5.1.0",
        "webidl-conversions": "^7.0.0"
      },
      "engines": {
        "node": ">=18"
      }
    }
  }
}

```

## NodeSentinel/demo-app/package.json

```json
{
  "name": "nodesentinel-demo-app",
  "version": "1.0.0",
  "description": "Vulnerable and hardened Express + MongoDB test target applications for NodeSentinel",
  "private": true,
  "scripts": {
    "install:all": "npm install && npm --prefix vulnerable install && npm --prefix secure install",
    "start:vulnerable": "node vulnerable/server.js",
    "start:secure": "node secure/server.js",
    "seed": "node seed.js",
    "verify": "node verify.js"
  },
  "dependencies": {
    "bcryptjs": "^2.4.3",
    "dotenv": "^16.4.7",
    "mongodb": "^6.12.0"
  }
}

```

## NodeSentinel/demo-app/secure/db.js

```javascript
const { MongoClient } = require('mongodb');

const DEFAULT_URI = 'mongodb://127.0.0.1:27017/demo_secure';

let client = null;
let db = null;

async function connectDB() {
  if (db) {
    return db;
  }

  const uri = process.env.MONGODB_URI || process.env.SECURE_MONGODB_URI || DEFAULT_URI;
  client = new MongoClient(uri, { serverSelectionTimeoutMS: 5000 });
  await client.connect();
  db = client.db();
  console.log(`[secure] Connected to MongoDB: ${db.databaseName}`);
  return db;
}

function getDB() {
  if (!db) {
    throw new Error('Database not connected. Call connectDB() first.');
  }
  return db;
}

async function closeDB() {
  if (client) {
    await client.close();
    client = null;
    db = null;
  }
}

module.exports = { connectDB, getDB, closeDB };

```

## NodeSentinel/demo-app/secure/middleware/auth.js

```javascript
const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const ALLOWED_ALGORITHMS = ['HS256'];
const TOKEN_EXPIRY = '15m';

function resolveJwtSecret() {
  const configured = process.env.JWT_SECRET || process.env.SECURE_JWT_SECRET;
  if (configured && configured.length >= 32) {
    return configured;
  }

  console.warn(
    '[secure] WARNING: JWT_SECRET not set or shorter than 32 characters; generating an ephemeral strong secret for this process.'
  );
  return crypto.randomBytes(32).toString('hex');
}

const JWT_SECRET = resolveJwtSecret();

function signToken(user) {
  const payload = {
    sub: String(user._id),
    username: user.username,
    role: user.role,
  };

  return jwt.sign(payload, JWT_SECRET, {
    algorithm: 'HS256',
    expiresIn: TOKEN_EXPIRY,
  });
}

function authenticate(req, res, next) {
  const authHeader = req.headers.authorization || '';
  let token = null;

  if (authHeader.startsWith('Bearer ')) {
    token = authHeader.slice(7).trim();
  } else if (req.cookies && typeof req.cookies.session_id === 'string') {
    token = req.cookies.session_id;
  }

  if (!token) {
    return res.status(401).json({ error: 'Authentication token required' });
  }

  try {
    const decodedComplete = jwt.decode(token, { complete: true });
    if (
      !decodedComplete ||
      !decodedComplete.header ||
      typeof decodedComplete.header.alg !== 'string' ||
      !ALLOWED_ALGORITHMS.includes(decodedComplete.header.alg)
    ) {
      return res.status(401).json({ error: 'Unsupported or unsigned JWT algorithm rejected' });
    }

    req.user = jwt.verify(token, JWT_SECRET, {
      algorithms: ALLOWED_ALGORITHMS,
    });
    return next();
  } catch (_) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

module.exports = { signToken, authenticate, ALLOWED_ALGORITHMS, TOKEN_EXPIRY };
```

## NodeSentinel/demo-app/secure/middleware/rateLimit.js

```javascript
const rateLimit = require('express-rate-limit');

const loginRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  limit: 5, // Allow up to 5 login attempts per IP per window
  standardHeaders: true,
  legacyHeaders: true,
  handler: (req, res) => {
    res.setHeader('Retry-After', String(15 * 60));
    return res.status(429).json({
      error: 'Too many login attempts. Please try again later.',
    });
  },
});

module.exports = { loginRateLimiter };
```

## NodeSentinel/demo-app/secure/package-lock.json

```json
{
  "name": "nodesentinel-demo-secure",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "nodesentinel-demo-secure",
      "version": "1.0.0",
      "dependencies": {
        "bcryptjs": "^2.4.3",
        "cookie-parser": "^1.4.7",
        "cors": "^2.8.5",
        "dotenv": "^16.4.7",
        "express": "^4.21.2",
        "express-mongo-sanitize": "^2.2.0",
        "express-rate-limit": "^7.5.0",
        "helmet": "^8.0.0",
        "joi": "^17.13.3",
        "jsonwebtoken": "^9.0.2",
        "mongodb": "^6.12.0"
      }
    },
    "node_modules/@hapi/hoek": {
      "version": "9.3.0",
      "resolved": "https://registry.npmjs.org/@hapi/hoek/-/hoek-9.3.0.tgz",
      "integrity": "sha512-/c6rf4UJlmHlC9b5BaNvzAcFv7HZ2QHaV0D4/HNlBdvFnvQq8RI4kYdhyPCl7Xj+oWvTWQ8ujhqS53LIgAe6KQ==",
      "license": "BSD-3-Clause"
    },
    "node_modules/@hapi/topo": {
      "version": "5.1.0",
      "resolved": "https://registry.npmjs.org/@hapi/topo/-/topo-5.1.0.tgz",
      "integrity": "sha512-foQZKJig7Ob0BMAYBfcJk8d77QtOe7Wo4ox7ff1lQYoNNAb6jwcY1ncdoy2e9wQZzvNy7ODZCYJkK8kzmcAnAg==",
      "license": "BSD-3-Clause",
      "dependencies": {
        "@hapi/hoek": "^9.0.0"
      }
    },
    "node_modules/@mongodb-js/saslprep": {
      "version": "1.6.3",
      "resolved": "https://registry.npmjs.org/@mongodb-js/saslprep/-/saslprep-1.6.3.tgz",
      "integrity": "sha512-aHGFvT95c82CoQ7hb6qXpz8Hcc5PJb3ZtQ+P01QDBbyQday0mjcrJPeNJOHCgWe0pGX0zKmKP+1mWi/I/BCX9Q==",
      "license": "MIT",
      "dependencies": {
        "sparse-bitfield": "^3.0.3"
      }
    },
    "node_modules/@sideway/address": {
      "version": "4.1.5",
      "resolved": "https://registry.npmjs.org/@sideway/address/-/address-4.1.5.tgz",
      "integrity": "sha512-IqO/DUQHUkPeixNQ8n0JA6102hT9CmaljNTPmQ1u8MEhBo/R4Q8eKLN/vGZxuebwOroDB4cbpjheD4+/sKFK4Q==",
      "license": "BSD-3-Clause",
      "dependencies": {
        "@hapi/hoek": "^9.0.0"
      }
    },
    "node_modules/@sideway/formula": {
      "version": "3.0.1",
      "resolved": "https://registry.npmjs.org/@sideway/formula/-/formula-3.0.1.tgz",
      "integrity": "sha512-/poHZJJVjx3L+zVD6g9KgHfYnb443oi7wLu/XKojDviHy6HOEOA6z1Trk5aR1dGcmPenJEgb2sK2I80LeS3MIg==",
      "license": "BSD-3-Clause"
    },
    "node_modules/@sideway/pinpoint": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/@sideway/pinpoint/-/pinpoint-2.0.0.tgz",
      "integrity": "sha512-RNiOoTPkptFtSVzQevY/yWtZwf/RxyVnPy/OcA9HBM3MlGDnBEYL5B41H0MTn0Uec8Hi+2qUtTfG2WWZBmMejQ==",
      "license": "BSD-3-Clause"
    },
    "node_modules/@types/webidl-conversions": {
      "version": "7.0.3",
      "resolved": "https://registry.npmjs.org/@types/webidl-conversions/-/webidl-conversions-7.0.3.tgz",
      "integrity": "sha512-CiJJvcRtIgzadHCYXw7dqEnMNRjhGZlYK05Mj9OyktqV8uVT8fD2BFOB7S1uwBE3Kj2Z+4UyPmFw/Ixgw/LAlA==",
      "license": "MIT"
    },
    "node_modules/@types/whatwg-url": {
      "version": "11.0.5",
      "resolved": "https://registry.npmjs.org/@types/whatwg-url/-/whatwg-url-11.0.5.tgz",
      "integrity": "sha512-coYR071JRaHa+xoEvvYqvnIHaVqaYrLPbsufM9BF63HkwI5Lgmy2QR8Q5K/lYDYo5AK82wOvSOS0UsLTpTG7uQ==",
      "license": "MIT",
      "dependencies": {
        "@types/webidl-conversions": "*"
      }
    },
    "node_modules/accepts": {
      "version": "1.3.8",
      "resolved": "https://registry.npmjs.org/accepts/-/accepts-1.3.8.tgz",
      "integrity": "sha512-PYAthTa2m2VKxuvSD3DPC/Gy+U+sOA1LAuT8mkmRuvw+NACSaeXEQ+NHcVF7rONl6qcaxV3Uuemwawk+7+SJLw==",
      "license": "MIT",
      "dependencies": {
        "mime-types": "~2.1.34",
        "negotiator": "0.6.3"
      },
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/array-flatten": {
      "version": "1.1.1",
      "resolved": "https://registry.npmjs.org/array-flatten/-/array-flatten-1.1.1.tgz",
      "integrity": "sha512-PCVAQswWemu6UdxsDFFX/+gVeYqKAod3D3UVm91jHwynguOwAvYPhx8nNlM++NqRcK6CxxpUafjmhIdKiHibqg==",
      "license": "MIT"
    },
    "node_modules/bcryptjs": {
      "version": "2.4.3",
      "resolved": "https://registry.npmjs.org/bcryptjs/-/bcryptjs-2.4.3.tgz",
      "integrity": "sha512-V/Hy/X9Vt7f3BbPJEi8BdVFMByHi+jNXrYkW3huaybV/kQ0KJg0Y6PkEMbn+zeT+i+SiKZ/HMqJGIIt4LZDqNQ==",
      "license": "MIT"
    },
    "node_modules/body-parser": {
      "version": "1.20.9",
      "resolved": "https://registry.npmjs.org/body-parser/-/body-parser-1.20.9.tgz",
      "integrity": "sha512-FISIQxV5u91Y9gvuFq3q/tA/qTqLJn3AhRcEvyozyhJTh5OBFFtv827AdHU7Rbyct4r+Ba1/99oFa1Y3yuFsdw==",
      "license": "MIT",
      "dependencies": {
        "bytes": "~3.1.2",
        "content-type": "~1.0.5",
        "debug": "2.6.9",
        "depd": "2.0.0",
        "destroy": "~1.2.0",
        "http-errors": "~2.0.1",
        "iconv-lite": "~0.4.24",
        "on-finished": "~2.4.1",
        "qs": "~6.16.0",
        "raw-body": "~2.5.3",
        "type-is": "~1.6.18",
        "unpipe": "~1.0.0"
      },
      "engines": {
        "node": ">= 0.8",
        "npm": "1.2.8000 || >= 1.4.16"
      }
    },
    "node_modules/bson": {
      "version": "6.10.4",
      "resolved": "https://registry.npmjs.org/bson/-/bson-6.10.4.tgz",
      "integrity": "sha512-WIsKqkSC0ABoBJuT1LEX+2HEvNmNKKgnTAyd0fL8qzK4SH2i9NXg+t08YtdZp/V9IZ33cxe3iV4yM0qg8lMQng==",
      "license": "Apache-2.0",
      "engines": {
        "node": ">=16.20.1"
      }
    },
    "node_modules/buffer-equal-constant-time": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/buffer-equal-constant-time/-/buffer-equal-constant-time-1.0.1.tgz",
      "integrity": "sha512-zRpUiDwd/xk6ADqPMATG8vc9VPrkck7T07OIx0gnjmJAnHnTVXNQG3vfvWNuiZIkwu9KrKdA1iJKfsfTVxE6NA==",
      "license": "BSD-3-Clause"
    },
    "node_modules/bytes": {
      "version": "3.1.2",
      "resolved": "https://registry.npmjs.org/bytes/-/bytes-3.1.2.tgz",
      "integrity": "sha512-/Nf7TyzTx6S3yRJObOAV7956r8cr2+Oj8AC5dt8wSP3BQAoeX58NoHyCU8P8zGkNXStjTSi6fzO6F0pBdcYbEg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/call-bind-apply-helpers": {
      "version": "1.0.2",
      "resolved": "https://registry.npmjs.org/call-bind-apply-helpers/-/call-bind-apply-helpers-1.0.2.tgz",
      "integrity": "sha512-Sp1ablJ0ivDkSzjcaJdxEunN5/XvksFJ2sMBFfq6x0ryhQV/2b/KwFe21cMpmHtPOSij8K99/wSfoEuTObmuMQ==",
      "license": "MIT",
      "dependencies": {
        "es-errors": "^1.3.0",
        "function-bind": "^1.1.2"
      },
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/call-bound": {
      "version": "1.0.4",
      "resolved": "https://registry.npmjs.org/call-bound/-/call-bound-1.0.4.tgz",
      "integrity": "sha512-+ys997U96po4Kx/ABpBCqhA9EuxJaQWDQg7295H4hBphv3IZg0boBKuwYpt4YXp6MZ5AmZQnU/tyMTlRpaSejg==",
      "license": "MIT",
      "dependencies": {
        "call-bind-apply-helpers": "^1.0.2",
        "get-intrinsic": "^1.3.0"
      },
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/content-disposition": {
      "version": "0.5.4",
      "resolved": "https://registry.npmjs.org/content-disposition/-/content-disposition-0.5.4.tgz",
      "integrity": "sha512-FveZTNuGw04cxlAiWbzi6zTAL/lhehaWbTtgluJh4/E95DqMwTmha3KZN1aAWA8cFIhHzMZUvLevkw5Rqk+tSQ==",
      "license": "MIT",
      "dependencies": {
        "safe-buffer": "5.2.1"
      },
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/content-type": {
      "version": "1.0.5",
      "resolved": "https://registry.npmjs.org/content-type/-/content-type-1.0.5.tgz",
      "integrity": "sha512-nTjqfcBFEipKdXCv4YDQWCfmcLZKm81ldF0pAopTvyrFGVbcR6P/VAAd5G7N+0tTr8QqiU0tFadD6FK4NtJwOA==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/cookie": {
      "version": "0.7.2",
      "resolved": "https://registry.npmjs.org/cookie/-/cookie-0.7.2.tgz",
      "integrity": "sha512-yki5XnKuf750l50uGTllt6kKILY4nQ1eNIQatoXEByZ5dWgnKqbnqmTrBE5B4N7lrMJKQ2ytWMiTO2o0v6Ew/w==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/cookie-parser": {
      "version": "1.4.7",
      "resolved": "https://registry.npmjs.org/cookie-parser/-/cookie-parser-1.4.7.tgz",
      "integrity": "sha512-nGUvgXnotP3BsjiLX2ypbQnWoGUPIIfHQNZkkC668ntrzGWEZVW70HDEB1qnNGMicPje6EttlIgzo51YSwNQGw==",
      "license": "MIT",
      "dependencies": {
        "cookie": "0.7.2",
        "cookie-signature": "1.0.6"
      },
      "engines": {
        "node": ">= 0.8.0"
      }
    },
    "node_modules/cookie-signature": {
      "version": "1.0.6",
      "resolved": "https://registry.npmjs.org/cookie-signature/-/cookie-signature-1.0.6.tgz",
      "integrity": "sha512-QADzlaHc8icV8I7vbaJXJwod9HWYp8uCqf1xa4OfNu1T7JVxQIrUgOWtHdNDtPiywmFbiS12VjotIXLrKM3orQ==",
      "license": "MIT"
    },
    "node_modules/cors": {
      "version": "2.8.6",
      "resolved": "https://registry.npmjs.org/cors/-/cors-2.8.6.tgz",
      "integrity": "sha512-tJtZBBHA6vjIAaF6EnIaq6laBBP9aq/Y3ouVJjEfoHbRBcHBAHYcMh/w8LDrk2PvIMMq8gmopa5D4V8RmbrxGw==",
      "license": "MIT",
      "dependencies": {
        "object-assign": "^4",
        "vary": "^1"
      },
      "engines": {
        "node": ">= 0.10"
      },
      "funding": {
        "type": "opencollective",
        "url": "https://opencollective.com/express"
      }
    },
    "node_modules/debug": {
      "version": "2.6.9",
      "resolved": "https://registry.npmjs.org/debug/-/debug-2.6.9.tgz",
      "integrity": "sha512-bC7ElrdJaJnPbAP+1EotYvqZsb3ecl5wi6Bfi6BJTUcNowp6cvspg0jXznRTKDjm/E7AdgFBVeAPVMNcKGsHMA==",
      "license": "MIT",
      "dependencies": {
        "ms": "2.0.0"
      }
    },
    "node_modules/depd": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/depd/-/depd-2.0.0.tgz",
      "integrity": "sha512-g7nH6P6dyDioJogAAGprGpCtVImJhpPk/roCzdb3fIh61/s/nPsfR6onyMwkCAR/OlC3yBC0lESvUoQEAssIrw==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/destroy": {
      "version": "1.2.0",
      "resolved": "https://registry.npmjs.org/destroy/-/destroy-1.2.0.tgz",
      "integrity": "sha512-2sJGJTaXIIaR1w4iJSNoN0hnMY7Gpc/n8D4qSCJw8QqFWXf7cuAgnEHxBpweaVcPevC2l3KpjYCx3NypQQgaJg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8",
        "npm": "1.2.8000 || >= 1.4.16"
      }
    },
    "node_modules/dotenv": {
      "version": "16.6.1",
      "resolved": "https://registry.npmjs.org/dotenv/-/dotenv-16.6.1.tgz",
      "integrity": "sha512-uBq4egWHTcTt33a72vpSG0z3HnPuIl6NqYcTrKEg2azoEyl2hpW0zqlxysq2pK9HlDIHyHyakeYaYnSAwd8bow==",
      "license": "BSD-2-Clause",
      "engines": {
        "node": ">=12"
      },
      "funding": {
        "url": "https://dotenvx.com"
      }
    },
    "node_modules/dunder-proto": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/dunder-proto/-/dunder-proto-1.0.1.tgz",
      "integrity": "sha512-KIN/nDJBQRcXw0MLVhZE9iQHmG68qAVIBg9CqmUYjmQIhgij9U5MFvrqkUL5FbtyyzZuOeOt0zdeRe4UY7ct+A==",
      "license": "MIT",
      "dependencies": {
        "call-bind-apply-helpers": "^1.0.1",
        "es-errors": "^1.3.0",
        "gopd": "^1.2.0"
      },
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/ecdsa-sig-formatter": {
      "version": "1.0.11",
      "resolved": "https://registry.npmjs.org/ecdsa-sig-formatter/-/ecdsa-sig-formatter-1.0.11.tgz",
      "integrity": "sha512-nagl3RYrbNv6kQkeJIpt6NJZy8twLB/2vtz6yN9Z4vRKHN4/QZJIEbqohALSgwKdnksuY3k5Addp5lg8sVoVcQ==",
      "license": "Apache-2.0",
      "dependencies": {
        "safe-buffer": "^5.0.1"
      }
    },
    "node_modules/ee-first": {
      "version": "1.1.1",
      "resolved": "https://registry.npmjs.org/ee-first/-/ee-first-1.1.1.tgz",
      "integrity": "sha512-WMwm9LhRUo+WUaRN+vRuETqG89IgZphVSNkdFgeb6sS/E4OrDIN7t48CAewSHXc6C8lefD8KKfr5vY61brQlow==",
      "license": "MIT"
    },
    "node_modules/encodeurl": {
      "version": "2.0.3",
      "resolved": "https://registry.npmjs.org/encodeurl/-/encodeurl-2.0.3.tgz",
      "integrity": "sha512-mIteYONiEfc4xWf2F1WXovh1c8npzS00vNeiUPdwFF+QlVJni+gNvpQltLMQhob8rew/bWWc/bGTuUr0EUGt0w==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8"
      },
      "funding": {
        "type": "opencollective",
        "url": "https://opencollective.com/express"
      }
    },
    "node_modules/es-define-property": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/es-define-property/-/es-define-property-1.0.1.tgz",
      "integrity": "sha512-e3nRfgfUZ4rNGL232gUgX06QNyyez04KdjFrF+LTRoOXmrOgFKDg4BCdsjW8EnT69eqdYGmRpJwiPVYNrCaW3g==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/es-errors": {
      "version": "1.3.0",
      "resolved": "https://registry.npmjs.org/es-errors/-/es-errors-1.3.0.tgz",
      "integrity": "sha512-Zf5H2Kxt2xjTvbJvP2ZWLEICxA6j+hAmMzIlypy4xcBg1vKVnx89Wy0GbS+kf5cwCVFFzdCFh2XSCFNULS6csw==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/es-object-atoms": {
      "version": "1.1.2",
      "resolved": "https://registry.npmjs.org/es-object-atoms/-/es-object-atoms-1.1.2.tgz",
      "integrity": "sha512-HWcBoN6NileqtSydK2FqHbS/LoDd2pqrnQHLyJzBj4kOp/ky2MWMN694xOfkK8/SnUsW2DH7EfyVlydKCsm1Zw==",
      "license": "MIT",
      "dependencies": {
        "es-errors": "^1.3.0"
      },
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/escape-html": {
      "version": "1.0.3",
      "resolved": "https://registry.npmjs.org/escape-html/-/escape-html-1.0.3.tgz",
      "integrity": "sha512-NiSupZ4OeuGwr68lGIeym/ksIZMJodUGOSCZ/FSnTxcrekbvqrgdUxlJOMpijaKZVjAJrWrGs/6Jy8OMuyj9ow==",
      "license": "MIT"
    },
    "node_modules/etag": {
      "version": "1.8.1",
      "resolved": "https://registry.npmjs.org/etag/-/etag-1.8.1.tgz",
      "integrity": "sha512-aIL5Fx7mawVa300al2BnEE4iNvo1qETxLrPI/o05L7z6go7fCw1J6EQmbK4FmJ2AS7kgVF/KEZWufBfdClMcPg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/express": {
      "version": "4.22.3",
      "resolved": "https://registry.npmjs.org/express/-/express-4.22.3.tgz",
      "integrity": "sha512-Bdcs4+3qlpVlx2NRn6fgX2Ue2/gGRaPeawebgclM0ERSCqDpA+owF1fdPwjJUTAJWMTuAaxjDf+hzb0/4eKvvw==",
      "license": "MIT",
      "dependencies": {
        "accepts": "~1.3.8",
        "array-flatten": "1.1.1",
        "body-parser": "~1.20.5",
        "content-disposition": "~0.5.4",
        "content-type": "~1.0.4",
        "cookie": "~0.7.1",
        "cookie-signature": "~1.0.6",
        "debug": "2.6.9",
        "depd": "2.0.0",
        "encodeurl": "~2.0.0",
        "escape-html": "~1.0.3",
        "etag": "~1.8.1",
        "finalhandler": "~1.3.1",
        "fresh": "~0.5.2",
        "http-errors": "~2.0.0",
        "merge-descriptors": "1.0.3",
        "methods": "~1.1.2",
        "on-finished": "~2.4.1",
        "parseurl": "~1.3.3",
        "path-to-regexp": "~0.1.13",
        "proxy-addr": "~2.0.7",
        "qs": "~6.16.0",
        "range-parser": "~1.2.1",
        "safe-buffer": "5.2.1",
        "send": "~0.19.0",
        "serve-static": "~1.16.2",
        "setprototypeof": "1.2.0",
        "statuses": "~2.0.1",
        "type-is": "~1.6.18",
        "utils-merge": "1.0.1",
        "vary": "~1.1.2"
      },
      "engines": {
        "node": ">= 0.10.0"
      },
      "funding": {
        "type": "opencollective",
        "url": "https://opencollective.com/express"
      }
    },
    "node_modules/express-mongo-sanitize": {
      "version": "2.2.0",
      "resolved": "https://registry.npmjs.org/express-mongo-sanitize/-/express-mongo-sanitize-2.2.0.tgz",
      "integrity": "sha512-PZBs5nwhD6ek9ZuP+W2xmpvcrHwXZxD5GdieX2dsjPbAbH4azOkrHbycBud2QRU+YQF1CT+pki/lZGedHgo/dQ==",
      "license": "MIT",
      "engines": {
        "node": ">=10"
      }
    },
    "node_modules/express-rate-limit": {
      "version": "7.5.1",
      "resolved": "https://registry.npmjs.org/express-rate-limit/-/express-rate-limit-7.5.1.tgz",
      "integrity": "sha512-7iN8iPMDzOMHPUYllBEsQdWVB6fPDMPqwjBaFrgr4Jgr/+okjvzAy+UHlYYL/Vs0OsOrMkwS6PJDkFlJwoxUnw==",
      "license": "MIT",
      "engines": {
        "node": ">= 16"
      },
      "funding": {
        "url": "https://github.com/sponsors/express-rate-limit"
      },
      "peerDependencies": {
        "express": ">= 4.11"
      }
    },
    "node_modules/finalhandler": {
      "version": "1.3.2",
      "resolved": "https://registry.npmjs.org/finalhandler/-/finalhandler-1.3.2.tgz",
      "integrity": "sha512-aA4RyPcd3badbdABGDuTXCMTtOneUCAYH/gxoYRTZlIJdF0YPWuGqiAsIrhNnnqdXGswYk6dGujem4w80UJFhg==",
      "license": "MIT",
      "dependencies": {
        "debug": "2.6.9",
        "encodeurl": "~2.0.0",
        "escape-html": "~1.0.3",
        "on-finished": "~2.4.1",
        "parseurl": "~1.3.3",
        "statuses": "~2.0.2",
        "unpipe": "~1.0.0"
      },
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/forwarded": {
      "version": "0.2.0",
      "resolved": "https://registry.npmjs.org/forwarded/-/forwarded-0.2.0.tgz",
      "integrity": "sha512-buRG0fpBtRHSTCOASe6hD258tEubFoRLb4ZNA6NxMVHNw2gOcwHo9wyablzMzOA5z9xA9L1KNjk/Nt6MT9aYow==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/fresh": {
      "version": "0.5.2",
      "resolved": "https://registry.npmjs.org/fresh/-/fresh-0.5.2.tgz",
      "integrity": "sha512-zJ2mQYM18rEFOudeV4GShTGIQ7RbzA7ozbU9I/XBpm7kqgMywgmylMwXHxZJmkVoYkna9d2pVXVXPdYTP9ej8Q==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/function-bind": {
      "version": "1.1.2",
      "resolved": "https://registry.npmjs.org/function-bind/-/function-bind-1.1.2.tgz",
      "integrity": "sha512-7XHNxH7qX9xG5mIwxkhumTox/MIRNcOgDrxWsMt2pAr23WHp6MrRlN7FBSFpCpr+oVO0F744iUgR82nJMfG2SA==",
      "license": "MIT",
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/get-intrinsic": {
      "version": "1.3.0",
      "resolved": "https://registry.npmjs.org/get-intrinsic/-/get-intrinsic-1.3.0.tgz",
      "integrity": "sha512-9fSjSaos/fRIVIp+xSJlE6lfwhES7LNtKaCBIamHsjr2na1BiABJPo0mOjjz8GJDURarmCPGqaiVg5mfjb98CQ==",
      "license": "MIT",
      "dependencies": {
        "call-bind-apply-helpers": "^1.0.2",
        "es-define-property": "^1.0.1",
        "es-errors": "^1.3.0",
        "es-object-atoms": "^1.1.1",
        "function-bind": "^1.1.2",
        "get-proto": "^1.0.1",
        "gopd": "^1.2.0",
        "has-symbols": "^1.1.0",
        "hasown": "^2.0.2",
        "math-intrinsics": "^1.1.0"
      },
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/get-proto": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/get-proto/-/get-proto-1.0.1.tgz",
      "integrity": "sha512-sTSfBjoXBp89JvIKIefqw7U2CCebsc74kiY6awiGogKtoSGbgjYE/G/+l9sF3MWFPNc9IcoOC4ODfKHfxFmp0g==",
      "license": "MIT",
      "dependencies": {
        "dunder-proto": "^1.0.1",
        "es-object-atoms": "^1.0.0"
      },
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/gopd": {
      "version": "1.2.0",
      "resolved": "https://registry.npmjs.org/gopd/-/gopd-1.2.0.tgz",
      "integrity": "sha512-ZUKRh6/kUFoAiTAtTYPZJ3hw9wNxx+BIBOijnlG9PnrJsCcSjs1wyyD6vJpaYtgnzDrKYRSqf3OO6Rfa93xsRg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/has-symbols": {
      "version": "1.1.0",
      "resolved": "https://registry.npmjs.org/has-symbols/-/has-symbols-1.1.0.tgz",
      "integrity": "sha512-1cDNdwJ2Jaohmb3sg4OmKaMBwuC48sYni5HUw2DvsC8LjGTLK9h+eb1X6RyuOHe4hT0ULCW68iomhjUoKUqlPQ==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/hasown": {
      "version": "2.0.4",
      "resolved": "https://registry.npmjs.org/hasown/-/hasown-2.0.4.tgz",
      "integrity": "sha512-T2UbfbBEF32wiepXIsMlTW9+dDYC6wMh/t/vYA4tuOMKqWz/n3vr1NFSxQiyP+zk2mXsoMA/i/7qV6LKut1t1A==",
      "license": "MIT",
      "dependencies": {
        "function-bind": "^1.1.2"
      },
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/helmet": {
      "version": "8.3.0",
      "resolved": "https://registry.npmjs.org/helmet/-/helmet-8.3.0.tgz",
      "integrity": "sha512-Qgpiaws3Sm30Av8Eah6sjMCZZwjlBu+E68rhpCWBshY1lb09HtLwj5GviX0OyQIn+ulUS0iX0AxN5n3tLZzz1w==",
      "license": "MIT",
      "engines": {
        "node": ">=18.0.0"
      },
      "funding": {
        "url": "https://github.com/sponsors/EvanHahn"
      }
    },
    "node_modules/http-errors": {
      "version": "2.0.1",
      "resolved": "https://registry.npmjs.org/http-errors/-/http-errors-2.0.1.tgz",
      "integrity": "sha512-4FbRdAX+bSdmo4AUFuS0WNiPz8NgFt+r8ThgNWmlrjQjt1Q7ZR9+zTlce2859x4KSXrwIsaeTqDoKQmtP8pLmQ==",
      "license": "MIT",
      "dependencies": {
        "depd": "~2.0.0",
        "inherits": "~2.0.4",
        "setprototypeof": "~1.2.0",
        "statuses": "~2.0.2",
        "toidentifier": "~1.0.1"
      },
      "engines": {
        "node": ">= 0.8"
      },
      "funding": {
        "type": "opencollective",
        "url": "https://opencollective.com/express"
      }
    },
    "node_modules/iconv-lite": {
      "version": "0.4.24",
      "resolved": "https://registry.npmjs.org/iconv-lite/-/iconv-lite-0.4.24.tgz",
      "integrity": "sha512-v3MXnZAcvnywkTUEZomIActle7RXXeedOR31wwl7VlyoXO4Qi9arvSenNQWne1TcRwhCL1HwLI21bEqdpj8/rA==",
      "license": "MIT",
      "dependencies": {
        "safer-buffer": ">= 2.1.2 < 3"
      },
      "engines": {
        "node": ">=0.10.0"
      }
    },
    "node_modules/inherits": {
      "version": "2.0.4",
      "resolved": "https://registry.npmjs.org/inherits/-/inherits-2.0.4.tgz",
      "integrity": "sha512-k/vGaX4/Yla3WzyMCvTQOXYeIHvqOKtnqBduzTHpzpQZzAskKMhZ2K+EnBiSM9zGSoIFeMpXKxa4dYeZIQqewQ==",
      "license": "ISC"
    },
    "node_modules/ipaddr.js": {
      "version": "1.9.1",
      "resolved": "https://registry.npmjs.org/ipaddr.js/-/ipaddr.js-1.9.1.tgz",
      "integrity": "sha512-0KI/607xoxSToH7GjN1FfSbLoU0+btTicjsQSWQlh/hZykN8KpmMf7uYwPW3R+akZ6R/w18ZlXSHBYXiYUPO3g==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.10"
      }
    },
    "node_modules/joi": {
      "version": "17.13.9",
      "resolved": "https://registry.npmjs.org/joi/-/joi-17.13.9.tgz",
      "integrity": "sha512-llFCT2rVtfwgBCaIqxtjim+iHqrgss4ONiGSYiiGH9jnjWq90ppSRffqmqKvwpa8W+YfILyQV6XyGcegXX2T4g==",
      "license": "BSD-3-Clause",
      "dependencies": {
        "@hapi/hoek": "^9.3.0",
        "@hapi/topo": "^5.1.0",
        "@sideway/address": "^4.1.5",
        "@sideway/formula": "^3.0.1",
        "@sideway/pinpoint": "^2.0.0"
      }
    },
    "node_modules/jsonwebtoken": {
      "version": "9.0.3",
      "resolved": "https://registry.npmjs.org/jsonwebtoken/-/jsonwebtoken-9.0.3.tgz",
      "integrity": "sha512-MT/xP0CrubFRNLNKvxJ2BYfy53Zkm++5bX9dtuPbqAeQpTVe0MQTFhao8+Cp//EmJp244xt6Drw/GVEGCUj40g==",
      "license": "MIT",
      "dependencies": {
        "jws": "^4.0.1",
        "lodash.includes": "^4.3.0",
        "lodash.isboolean": "^3.0.3",
        "lodash.isinteger": "^4.0.4",
        "lodash.isnumber": "^3.0.3",
        "lodash.isplainobject": "^4.0.6",
        "lodash.isstring": "^4.0.1",
        "lodash.once": "^4.0.0",
        "ms": "^2.1.1",
        "semver": "^7.5.4"
      },
      "engines": {
        "node": ">=12",
        "npm": ">=6"
      }
    },
    "node_modules/jsonwebtoken/node_modules/ms": {
      "version": "2.1.3",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
      "integrity": "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==",
      "license": "MIT"
    },
    "node_modules/jwa": {
      "version": "2.0.1",
      "resolved": "https://registry.npmjs.org/jwa/-/jwa-2.0.1.tgz",
      "integrity": "sha512-hRF04fqJIP8Abbkq5NKGN0Bbr3JxlQ+qhZufXVr0DvujKy93ZCbXZMHDL4EOtodSbCWxOqR8MS1tXA5hwqCXDg==",
      "license": "MIT",
      "dependencies": {
        "buffer-equal-constant-time": "^1.0.1",
        "ecdsa-sig-formatter": "1.0.11",
        "safe-buffer": "^5.0.1"
      }
    },
    "node_modules/jws": {
      "version": "4.0.1",
      "resolved": "https://registry.npmjs.org/jws/-/jws-4.0.1.tgz",
      "integrity": "sha512-EKI/M/yqPncGUUh44xz0PxSidXFr/+r0pA70+gIYhjv+et7yxM+s29Y+VGDkovRofQem0fs7Uvf4+YmAdyRduA==",
      "license": "MIT",
      "dependencies": {
        "jwa": "^2.0.1",
        "safe-buffer": "^5.0.1"
      }
    },
    "node_modules/lodash.includes": {
      "version": "4.3.0",
      "resolved": "https://registry.npmjs.org/lodash.includes/-/lodash.includes-4.3.0.tgz",
      "integrity": "sha512-W3Bx6mdkRTGtlJISOvVD/lbqjTlPPUDTMnlXZFnVwi9NKJ6tiAk6LVdlhZMm17VZisqhKcgzpO5Wz91PCt5b0w==",
      "license": "MIT"
    },
    "node_modules/lodash.isboolean": {
      "version": "3.0.3",
      "resolved": "https://registry.npmjs.org/lodash.isboolean/-/lodash.isboolean-3.0.3.tgz",
      "integrity": "sha512-Bz5mupy2SVbPHURB98VAcw+aHh4vRV5IPNhILUCsOzRmsTmSQ17jIuqopAentWoehktxGd9e/hbIXq980/1QJg==",
      "license": "MIT"
    },
    "node_modules/lodash.isinteger": {
      "version": "4.0.4",
      "resolved": "https://registry.npmjs.org/lodash.isinteger/-/lodash.isinteger-4.0.4.tgz",
      "integrity": "sha512-DBwtEWN2caHQ9/imiNeEA5ys1JoRtRfY3d7V9wkqtbycnAmTvRRmbHKDV4a0EYc678/dia0jrte4tjYwVBaZUA==",
      "license": "MIT"
    },
    "node_modules/lodash.isnumber": {
      "version": "3.0.3",
      "resolved": "https://registry.npmjs.org/lodash.isnumber/-/lodash.isnumber-3.0.3.tgz",
      "integrity": "sha512-QYqzpfwO3/CWf3XP+Z+tkQsfaLL/EnUlXWVkIk5FUPc4sBdTehEqZONuyRt2P67PXAk+NXmTBcc97zw9t1FQrw==",
      "license": "MIT"
    },
    "node_modules/lodash.isplainobject": {
      "version": "4.0.6",
      "resolved": "https://registry.npmjs.org/lodash.isplainobject/-/lodash.isplainobject-4.0.6.tgz",
      "integrity": "sha512-oSXzaWypCMHkPC3NvBEaPHf0KsA5mvPrOPgQWDsbg8n7orZ290M0BmC/jgRZ4vcJ6DTAhjrsSYgdsW/F+MFOBA==",
      "license": "MIT"
    },
    "node_modules/lodash.isstring": {
      "version": "4.0.1",
      "resolved": "https://registry.npmjs.org/lodash.isstring/-/lodash.isstring-4.0.1.tgz",
      "integrity": "sha512-0wJxfxH1wgO3GrbuP+dTTk7op+6L41QCXbGINEmD+ny/G/eCqGzxyCsh7159S+mgDDcoarnBw6PC1PS5+wUGgw==",
      "license": "MIT"
    },
    "node_modules/lodash.once": {
      "version": "4.1.1",
      "resolved": "https://registry.npmjs.org/lodash.once/-/lodash.once-4.1.1.tgz",
      "integrity": "sha512-Sb487aTOCr9drQVL8pIxOzVhafOjZN9UU54hiN8PU3uAiSV7lx1yYNpbNmex2PK6dSJoNTSJUUswT651yww3Mg==",
      "license": "MIT"
    },
    "node_modules/math-intrinsics": {
      "version": "1.1.0",
      "resolved": "https://registry.npmjs.org/math-intrinsics/-/math-intrinsics-1.1.0.tgz",
      "integrity": "sha512-/IXtbwEk5HTPyEwyKX6hGkYXxM9nbj64B+ilVJnC/R6B0pH5G4V3b0pVbL7DBj4tkhBAppbQUlf6F6Xl9LHu1g==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/media-typer": {
      "version": "0.3.0",
      "resolved": "https://registry.npmjs.org/media-typer/-/media-typer-0.3.0.tgz",
      "integrity": "sha512-dq+qelQ9akHpcOl/gUVRTxVIOkAJ1wR3QAvb4RsVjS8oVoFjDGTc679wJYmUmknUF5HwMLOgb5O+a3KxfWapPQ==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/memory-pager": {
      "version": "1.5.0",
      "resolved": "https://registry.npmjs.org/memory-pager/-/memory-pager-1.5.0.tgz",
      "integrity": "sha512-ZS4Bp4r/Zoeq6+NLJpP+0Zzm0pR8whtGPf1XExKLJBAczGMnSi3It14OiNCStjQjM6NU1okjQGSxgEZN8eBYKg==",
      "license": "MIT"
    },
    "node_modules/merge-descriptors": {
      "version": "1.0.3",
      "resolved": "https://registry.npmjs.org/merge-descriptors/-/merge-descriptors-1.0.3.tgz",
      "integrity": "sha512-gaNvAS7TZ897/rVaZ0nMtAyxNyi/pdbjbAwUpFQpN70GqnVfOiXpeUUMKRBmzXaSQ8DdTX4/0ms62r2K+hE6mQ==",
      "license": "MIT",
      "funding": {
        "url": "https://github.com/sponsors/sindresorhus"
      }
    },
    "node_modules/methods": {
      "version": "1.1.2",
      "resolved": "https://registry.npmjs.org/methods/-/methods-1.1.2.tgz",
      "integrity": "sha512-iclAHeNqNm68zFtnZ0e+1L2yUIdvzNoauKU4WBA3VvH/vPFieF7qfRlwUZU+DA9P9bPXIS90ulxoUoCH23sV2w==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/mime": {
      "version": "1.6.0",
      "resolved": "https://registry.npmjs.org/mime/-/mime-1.6.0.tgz",
      "integrity": "sha512-x0Vn8spI+wuJ1O6S7gnbaQg8Pxh4NNHb7KSINmEWKiPE4RKOplvijn+NkmYmmRgP68mc70j2EbeTFRsrswaQeg==",
      "license": "MIT",
      "bin": {
        "mime": "cli.js"
      },
      "engines": {
        "node": ">=4"
      }
    },
    "node_modules/mime-db": {
      "version": "1.52.0",
      "resolved": "https://registry.npmjs.org/mime-db/-/mime-db-1.52.0.tgz",
      "integrity": "sha512-sPU4uV7dYlvtWJxwwxHD0PuihVNiE7TyAbQ5SWxDCB9mUYvOgroQOwYQQOKPJ8CIbE+1ETVlOoK1UC2nU3gYvg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/mime-types": {
      "version": "2.1.35",
      "resolved": "https://registry.npmjs.org/mime-types/-/mime-types-2.1.35.tgz",
      "integrity": "sha512-ZDY+bPm5zTTF+YpCrAU9nK0UgICYPT0QtT1NZWFv4s++TNkcgVaT0g6+4R2uI4MjQjzysHB1zxuWL50hzaeXiw==",
      "license": "MIT",
      "dependencies": {
        "mime-db": "1.52.0"
      },
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/mongodb": {
      "version": "6.22.0",
      "resolved": "https://registry.npmjs.org/mongodb/-/mongodb-6.22.0.tgz",
      "integrity": "sha512-k9YPpPXZEVyT4kjglCen99LCDToxzM+R89x3cMp8kSWb1gnXDvrsEJQh3FQ4t4jS9+ZA4yBOojHNS1oAB5qwQg==",
      "license": "Apache-2.0",
      "dependencies": {
        "@mongodb-js/saslprep": "^1.3.0",
        "bson": "^6.10.4",
        "mongodb-connection-string-url": "^3.0.2"
      },
      "engines": {
        "node": ">=16.20.1"
      },
      "peerDependencies": {
        "@aws-sdk/credential-providers": "^3.188.0",
        "@mongodb-js/zstd": "^1.1.0 || ^2.0.0",
        "gcp-metadata": "^5.2.0",
        "kerberos": "^2.0.1",
        "mongodb-client-encryption": ">=6.0.0 <7",
        "snappy": "^7.3.2",
        "socks": "^2.7.1"
      },
      "peerDependenciesMeta": {
        "@aws-sdk/credential-providers": {
          "optional": true
        },
        "@mongodb-js/zstd": {
          "optional": true
        },
        "gcp-metadata": {
          "optional": true
        },
        "kerberos": {
          "optional": true
        },
        "mongodb-client-encryption": {
          "optional": true
        },
        "snappy": {
          "optional": true
        },
        "socks": {
          "optional": true
        }
      }
    },
    "node_modules/mongodb-connection-string-url": {
      "version": "3.0.2",
      "resolved": "https://registry.npmjs.org/mongodb-connection-string-url/-/mongodb-connection-string-url-3.0.2.tgz",
      "integrity": "sha512-rMO7CGo/9BFwyZABcKAWL8UJwH/Kc2x0g72uhDWzG48URRax5TCIcJ7Rc3RZqffZzO/Gwff/jyKwCU9TN8gehA==",
      "license": "Apache-2.0",
      "dependencies": {
        "@types/whatwg-url": "^11.0.2",
        "whatwg-url": "^14.1.0 || ^13.0.0"
      }
    },
    "node_modules/ms": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.0.0.tgz",
      "integrity": "sha512-Tpp60P6IUJDTuOq/5Z8cdskzJujfwqfOTkrwIwj7IRISpnkJnT6SyJ4PCPnGMoFjC9ddhal5KVIYtAt97ix05A==",
      "license": "MIT"
    },
    "node_modules/negotiator": {
      "version": "0.6.3",
      "resolved": "https://registry.npmjs.org/negotiator/-/negotiator-0.6.3.tgz",
      "integrity": "sha512-+EUsqGPLsM+j/zdChZjsnX51g4XrHFOIXwfnCVPGlQk/k5giakcKsuxCObBRu6DSm9opw/O6slWbJdghQM4bBg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/object-assign": {
      "version": "4.1.1",
      "resolved": "https://registry.npmjs.org/object-assign/-/object-assign-4.1.1.tgz",
      "integrity": "sha512-rJgTQnkUnH1sFw8yT6VSU3zD3sWmu6sZhIseY8VX+GRu3P6F7Fu+JNDoXfklElbLJSnc3FUQHVe4cU5hj+BcUg==",
      "license": "MIT",
      "engines": {
        "node": ">=0.10.0"
      }
    },
    "node_modules/object-inspect": {
      "version": "1.14.0",
      "resolved": "https://registry.npmjs.org/object-inspect/-/object-inspect-1.14.0.tgz",
      "integrity": "sha512-IVgHNlp/jwQX271+Xzoq9LZNTWXxZK+cEOrGBOBxXNbn7fapnZ+Ts6TVMgNOuAezwG2wdtnMX97tTPK6VEnuOQ==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/on-finished": {
      "version": "2.4.2",
      "resolved": "https://registry.npmjs.org/on-finished/-/on-finished-2.4.2.tgz",
      "integrity": "sha512-ATWUv387i+nLD49EiDoOft5scf32Vsdz3ktrQJG9bi7jRFmaXTssvyvj1EmeKVVgvesbqUtvQQvaS2TpTukAZQ==",
      "license": "MIT",
      "dependencies": {
        "ee-first": "1.1.1"
      },
      "engines": {
        "node": ">= 0.8"
      },
      "funding": {
        "type": "opencollective",
        "url": "https://opencollective.com/express"
      }
    },
    "node_modules/parseurl": {
      "version": "1.3.3",
      "resolved": "https://registry.npmjs.org/parseurl/-/parseurl-1.3.3.tgz",
      "integrity": "sha512-CiyeOxFT/JZyN5m0z9PfXw4SCBJ6Sygz1Dpl0wqjlhDEGGBP1GnsUVEL0p63hoG1fcj3fHynXi9NYO4nWOL+qQ==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/path-to-regexp": {
      "version": "0.1.13",
      "resolved": "https://registry.npmjs.org/path-to-regexp/-/path-to-regexp-0.1.13.tgz",
      "integrity": "sha512-A/AGNMFN3c8bOlvV9RreMdrv7jsmF9XIfDeCd87+I8RNg6s78BhJxMu69NEMHBSJFxKidViTEdruRwEk/WIKqA==",
      "license": "MIT"
    },
    "node_modules/proxy-addr": {
      "version": "2.0.8",
      "resolved": "https://registry.npmjs.org/proxy-addr/-/proxy-addr-2.0.8.tgz",
      "integrity": "sha512-5nnx0yGyVUcY6t9RnWcARWtwT9F1D8O9rt08htPvnd49W1IgZtmLkhu9WfMzQj1cFxjHIO6connUNVW5k7AVyQ==",
      "license": "MIT",
      "dependencies": {
        "forwarded": "0.2.0",
        "ipaddr.js": "1.9.1"
      },
      "engines": {
        "node": ">= 0.10"
      },
      "funding": {
        "type": "opencollective",
        "url": "https://opencollective.com/express"
      }
    },
    "node_modules/punycode": {
      "version": "2.3.1",
      "resolved": "https://registry.npmjs.org/punycode/-/punycode-2.3.1.tgz",
      "integrity": "sha512-vYt7UD1U9Wg6138shLtLOvdAu+8DsC/ilFtEVHcH+wydcSpNE20AfSOduf6MkRFahL5FY7X1oU7nKVZFtfq8Fg==",
      "license": "MIT",
      "engines": {
        "node": ">=6"
      }
    },
    "node_modules/qs": {
      "version": "6.16.2",
      "resolved": "https://registry.npmjs.org/qs/-/qs-6.16.2.tgz",
      "integrity": "sha512-VYdnB5S7/0IeXzBacUtwNAaM6d7Y/PgYnNC7bJCI6meqA/OgnsQbZMtVW8Dt2D1PHgbHGtYmhSoEIgvt7xZ2ZA==",
      "license": "BSD-3-Clause",
      "dependencies": {
        "es-define-property": "^1.0.1",
        "side-channel": "^1.1.1"
      },
      "engines": {
        "node": ">=0.6"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/range-parser": {
      "version": "1.2.1",
      "resolved": "https://registry.npmjs.org/range-parser/-/range-parser-1.2.1.tgz",
      "integrity": "sha512-Hrgsx+orqoygnmhFbKaHE6c296J+HTAQXoxEF6gNupROmmGJRoyzfG3ccAveqCBrwr/2yxQ5BVd/GTl5agOwSg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/raw-body": {
      "version": "2.5.3",
      "resolved": "https://registry.npmjs.org/raw-body/-/raw-body-2.5.3.tgz",
      "integrity": "sha512-s4VSOf6yN0rvbRZGxs8Om5CWj6seneMwK3oDb4lWDH0UPhWcxwOWw5+qk24bxq87szX1ydrwylIOp2uG1ojUpA==",
      "license": "MIT",
      "dependencies": {
        "bytes": "~3.1.2",
        "http-errors": "~2.0.1",
        "iconv-lite": "~0.4.24",
        "unpipe": "~1.0.0"
      },
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/safe-buffer": {
      "version": "5.2.1",
      "resolved": "https://registry.npmjs.org/safe-buffer/-/safe-buffer-5.2.1.tgz",
      "integrity": "sha512-rp3So07KcdmmKbGvgaNxQSJr7bGVSVk5S9Eq1F+ppbRo70+YeaDxkw5Dd8NPN+GD6bjnYm2VuPuCXmpuYvmCXQ==",
      "funding": [
        {
          "type": "github",
          "url": "https://github.com/sponsors/feross"
        },
        {
          "type": "patreon",
          "url": "https://www.patreon.com/feross"
        },
        {
          "type": "consulting",
          "url": "https://feross.org/support"
        }
      ],
      "license": "MIT"
    },
    "node_modules/safer-buffer": {
      "version": "2.1.2",
      "resolved": "https://registry.npmjs.org/safer-buffer/-/safer-buffer-2.1.2.tgz",
      "integrity": "sha512-YZo3K82SD7Riyi0E1EQPojLz7kpepnSQI9IyPbHHg1XXXevb5dJI7tpyN2ADxGcQbHG7vcyRHk0cbwqcQriUtg==",
      "license": "MIT"
    },
    "node_modules/semver": {
      "version": "7.8.6",
      "resolved": "https://registry.npmjs.org/semver/-/semver-7.8.6.tgz",
      "integrity": "sha512-9lpSSU4Mly3mrtruwLs1eLK6+gzbzqeBFwRNjIjE+9LuDpWdYctrQlQ3ej1Ilgi7gknpsTRnPoLP8DpCHqHIJw==",
      "license": "ISC",
      "bin": {
        "semver": "bin/semver.js"
      },
      "engines": {
        "node": ">=10"
      }
    },
    "node_modules/send": {
      "version": "0.19.2",
      "resolved": "https://registry.npmjs.org/send/-/send-0.19.2.tgz",
      "integrity": "sha512-VMbMxbDeehAxpOtWJXlcUS5E8iXh6QmN+BkRX1GARS3wRaXEEgzCcB10gTQazO42tpNIya8xIyNx8fll1OFPrg==",
      "license": "MIT",
      "dependencies": {
        "debug": "2.6.9",
        "depd": "2.0.0",
        "destroy": "1.2.0",
        "encodeurl": "~2.0.0",
        "escape-html": "~1.0.3",
        "etag": "~1.8.1",
        "fresh": "~0.5.2",
        "http-errors": "~2.0.1",
        "mime": "1.6.0",
        "ms": "2.1.3",
        "on-finished": "~2.4.1",
        "range-parser": "~1.2.1",
        "statuses": "~2.0.2"
      },
      "engines": {
        "node": ">= 0.8.0"
      }
    },
    "node_modules/send/node_modules/ms": {
      "version": "2.1.3",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
      "integrity": "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==",
      "license": "MIT"
    },
    "node_modules/serve-static": {
      "version": "1.16.3",
      "resolved": "https://registry.npmjs.org/serve-static/-/serve-static-1.16.3.tgz",
      "integrity": "sha512-x0RTqQel6g5SY7Lg6ZreMmsOzncHFU7nhnRWkKgWuMTu5NN0DR5oruckMqRvacAN9d5w6ARnRBXl9xhDCgfMeA==",
      "license": "MIT",
      "dependencies": {
        "encodeurl": "~2.0.0",
        "escape-html": "~1.0.3",
        "parseurl": "~1.3.3",
        "send": "~0.19.1"
      },
      "engines": {
        "node": ">= 0.8.0"
      }
    },
    "node_modules/setprototypeof": {
      "version": "1.2.0",
      "resolved": "https://registry.npmjs.org/setprototypeof/-/setprototypeof-1.2.0.tgz",
      "integrity": "sha512-E5LDX7Wrp85Kil5bhZv46j8jOeboKq5JMmYM3gVGdGH8xFpPWXUMsNrlODCrkoxMEeNi/XZIwuRvY4XNwYMJpw==",
      "license": "ISC"
    },
    "node_modules/side-channel": {
      "version": "1.1.1",
      "resolved": "https://registry.npmjs.org/side-channel/-/side-channel-1.1.1.tgz",
      "integrity": "sha512-6x6dK6zJdpTzF4sQeNYxwtvBzf6Eg4GtlesS94HOvTudUeyK2WXAaIfmDgsyslYrRBeFIlsi54AYsFGUuhmvrQ==",
      "license": "MIT",
      "dependencies": {
        "es-errors": "^1.3.0",
        "object-inspect": "^1.13.4",
        "side-channel-list": "^1.0.1",
        "side-channel-map": "^1.0.1",
        "side-channel-weakmap": "^1.0.2"
      },
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/side-channel-list": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/side-channel-list/-/side-channel-list-1.0.1.tgz",
      "integrity": "sha512-mjn/0bi/oUURjc5Xl7IaWi/OJJJumuoJFQJfDDyO46+hBWsfaVM65TBHq2eoZBhzl9EchxOijpkbRC8SVBQU0w==",
      "license": "MIT",
      "dependencies": {
        "es-errors": "^1.3.0",
        "object-inspect": "^1.13.4"
      },
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/side-channel-map": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/side-channel-map/-/side-channel-map-1.0.1.tgz",
      "integrity": "sha512-VCjCNfgMsby3tTdo02nbjtM/ewra6jPHmpThenkTYh8pG9ucZ/1P8So4u4FGBek/BjpOVsDCMoLA/iuBKIFXRA==",
      "license": "MIT",
      "dependencies": {
        "call-bound": "^1.0.2",
        "es-errors": "^1.3.0",
        "get-intrinsic": "^1.2.5",
        "object-inspect": "^1.13.3"
      },
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/side-channel-weakmap": {
      "version": "1.0.2",
      "resolved": "https://registry.npmjs.org/side-channel-weakmap/-/side-channel-weakmap-1.0.2.tgz",
      "integrity": "sha512-WPS/HvHQTYnHisLo9McqBHOJk2FkHO/tlpvldyrnem4aeQp4hai3gythswg6p01oSoTl58rcpiFAjF2br2Ak2A==",
      "license": "MIT",
      "dependencies": {
        "call-bound": "^1.0.2",
        "es-errors": "^1.3.0",
        "get-intrinsic": "^1.2.5",
        "object-inspect": "^1.13.3",
        "side-channel-map": "^1.0.1"
      },
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/sparse-bitfield": {
      "version": "3.0.3",
      "resolved": "https://registry.npmjs.org/sparse-bitfield/-/sparse-bitfield-3.0.3.tgz",
      "integrity": "sha512-kvzhi7vqKTfkh0PZU+2D2PIllw2ymqJKujUcyPMd9Y75Nv4nPbGJZXNhxsgdQab2BmlDct1YnfQCguEvHr7VsQ==",
      "license": "MIT",
      "dependencies": {
        "memory-pager": "^1.0.2"
      }
    },
    "node_modules/statuses": {
      "version": "2.0.2",
      "resolved": "https://registry.npmjs.org/statuses/-/statuses-2.0.2.tgz",
      "integrity": "sha512-DvEy55V3DB7uknRo+4iOGT5fP1slR8wQohVdknigZPMpMstaKJQWhwiYBACJE3Ul2pTnATihhBYnRhZQHGBiRw==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/toidentifier": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/toidentifier/-/toidentifier-1.0.1.tgz",
      "integrity": "sha512-o5sSPKEkg/DIQNmH43V0/uerLrpzVedkUh8tGNvaeXpfpuwjKenlSox/2O/BTlZUtEe+JG7s5YhEz608PlAHRA==",
      "license": "MIT",
      "engines": {
        "node": ">=0.6"
      }
    },
    "node_modules/tr46": {
      "version": "5.1.1",
      "resolved": "https://registry.npmjs.org/tr46/-/tr46-5.1.1.tgz",
      "integrity": "sha512-hdF5ZgjTqgAntKkklYw0R03MG2x/bSzTtkxmIRw/sTNV8YXsCJ1tfLAX23lhxhHJlEf3CRCOCGGWw3vI3GaSPw==",
      "license": "MIT",
      "dependencies": {
        "punycode": "^2.3.1"
      },
      "engines": {
        "node": ">=18"
      }
    },
    "node_modules/type-is": {
      "version": "1.6.18",
      "resolved": "https://registry.npmjs.org/type-is/-/type-is-1.6.18.tgz",
      "integrity": "sha512-TkRKr9sUTxEH8MdfuCSP7VizJyzRNMjj2J2do2Jr3Kym598JVdEksuzPQCnlFPW4ky9Q+iA+ma9BGm06XQBy8g==",
      "license": "MIT",
      "dependencies": {
        "media-typer": "0.3.0",
        "mime-types": "~2.1.24"
      },
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/unpipe": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/unpipe/-/unpipe-1.0.0.tgz",
      "integrity": "sha512-pjy2bYhSsufwWlKwPc+l3cN7+wuJlK6uz0YdJEOlQDbl6jo/YlPi4mb8agUkVC8BF7V8NuzeyPNqRksA3hztKQ==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/utils-merge": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/utils-merge/-/utils-merge-1.0.1.tgz",
      "integrity": "sha512-pMZTvIkT1d+TFGvDOqodOclx0QWkkgi6Tdoa8gC8ffGAAqz9pzPTZWAybbsHHoED/ztMtkv/VoYTYyShUn81hA==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.4.0"
      }
    },
    "node_modules/vary": {
      "version": "1.1.2",
      "resolved": "https://registry.npmjs.org/vary/-/vary-1.1.2.tgz",
      "integrity": "sha512-BNGbWLfd0eUPabhkXUVm0j8uuvREyTh5ovRa/dyow/BqAbZJyC+5fU+IzQOzmAKzYqYRAISoRhdQr3eIZ/PXqg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/webidl-conversions": {
      "version": "7.0.0",
      "resolved": "https://registry.npmjs.org/webidl-conversions/-/webidl-conversions-7.0.0.tgz",
      "integrity": "sha512-VwddBukDzu71offAQR975unBIGqfKZpM+8ZX6ySk8nYhVoo5CYaZyzt3YBvYtRtO+aoGlqxPg/B87NGVZ/fu6g==",
      "license": "BSD-2-Clause",
      "engines": {
        "node": ">=12"
      }
    },
    "node_modules/whatwg-url": {
      "version": "14.2.0",
      "resolved": "https://registry.npmjs.org/whatwg-url/-/whatwg-url-14.2.0.tgz",
      "integrity": "sha512-De72GdQZzNTUBBChsXueQUnPKDkg/5A5zp7pFDuQAj5UFoENpiACU0wlCvzpAGnTkj++ihpKwKyYewn/XNUbKw==",
      "license": "MIT",
      "dependencies": {
        "tr46": "^5.1.0",
        "webidl-conversions": "^7.0.0"
      },
      "engines": {
        "node": ">=18"
      }
    }
  }
}
```

## NodeSentinel/demo-app/secure/package.json

```json
{
  "name": "nodesentinel-demo-secure",
  "version": "1.0.0",
  "description": "Hardened Express + MongoDB reference application for NodeSentinel",
  "private": true,
  "main": "server.js",
  "scripts": {
    "start": "node server.js"
  },
  "dependencies": {
    "bcryptjs": "^2.4.3",
    "cookie-parser": "^1.4.7",
    "cors": "^2.8.5",
    "dotenv": "^16.4.7",
    "express": "^4.21.2",
    "express-mongo-sanitize": "^2.2.0",
    "express-rate-limit": "^7.5.0",
    "helmet": "^8.0.0",
    "joi": "^17.13.3",
    "jsonwebtoken": "^9.0.2",
    "mongodb": "^6.12.0"
  }
}

```

## NodeSentinel/demo-app/secure/routes/auth.js

```javascript
const express = require("express");
const bcrypt = require("bcryptjs");
const Joi = require("joi");
const { getDB } = require("../db");
const { signToken, authenticate } = require("../middleware/auth");
const { loginRateLimiter } = require("../middleware/rateLimit");

const router = express.Router();

const MAX_FAILED_ATTEMPTS = 5;
const LOCK_DURATION_MS = 15 * 60 * 1000; // 15 minutes

const loginSchema = Joi.object({
  username: Joi.string().trim().min(1).max(64).required(),
  password: Joi.string().min(1).max(128).required(),
});

async function handleLogin(req, res) {
  try {
    const { error, value } = loginSchema.validate(req.body, {
      convert: false,
      stripUnknown: true,
    });

    if (error) {
      return res
        .status(400)
        .json({ error: "Invalid username or password format" });
    }

    const { username, password } = value;
    const db = getDB();
    const users = db.collection("users");

    const user = await users.findOne({ username: String(username) });

    if (!user) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    const now = new Date();
    if (user.lockUntil && new Date(user.lockUntil) > now) {
      const retrySeconds = Math.ceil(
        (new Date(user.lockUntil).getTime() - now.getTime()) / 1000,
      );
      res.setHeader("Retry-After", String(Math.max(1, retrySeconds)));
      return res.status(423).json({
        error:
          "Account temporarily locked due to too many failed login attempts.",
      });
    }

    const passwordMatches = await bcrypt.compare(
      password,
      user.passwordHash || "",
    );

    if (!passwordMatches) {
      const now = new Date();
      const newLockUntil = new Date(now.getTime() + LOCK_DURATION_MS);

      // Increment the counter and apply the lock atomically.
      // The pipeline prevents concurrent requests from overwriting each other's counts.
      const updateResult = await users.updateOne(
        {
          _id: user._id,
          $or: [
            { lockUntil: { $exists: false } },
            { lockUntil: null },
            { lockUntil: { $lte: now } },
          ],
        },
        [
          {
            $set: {
              failedLoginAttempts: {
                $cond: [
                  {
                    $and: [
                      { $ne: [{ $ifNull: ["$lockUntil", null] }, null] },
                      { $lte: ["$lockUntil", now] },
                    ],
                  },
                  1,
                  { $add: [{ $ifNull: ["$failedLoginAttempts", 0] }, 1] },
                ],
              },
              lockUntil: {
                $cond: [
                  {
                    $and: [
                      { $ne: [{ $ifNull: ["$lockUntil", null] }, null] },
                      { $lte: ["$lockUntil", now] },
                    ],
                  },
                  null,
                  { $ifNull: ["$lockUntil", null] },
                ],
              },
            },
          },
          {
            $set: {
              lockUntil: {
                $cond: [
                  { $gte: ["$failedLoginAttempts", MAX_FAILED_ATTEMPTS] },
                  newLockUntil,
                  "$lockUntil",
                ],
              },
            },
          },
        ],
      );

      // Another concurrent request may have locked the account first.
      const updatedUser = await users.findOne({ _id: user._id });

      if (
        updateResult.matchedCount === 0 ||
        (updatedUser?.lockUntil && new Date(updatedUser.lockUntil) > new Date())
      ) {
        const lockUntil = updatedUser?.lockUntil
          ? new Date(updatedUser.lockUntil)
          : null;

        if (lockUntil && lockUntil > new Date()) {
          const retrySeconds = Math.ceil(
            (lockUntil.getTime() - Date.now()) / 1000,
          );

          res.setHeader("Retry-After", String(Math.max(1, retrySeconds)));

          return res.status(423).json({
            error:
              "Account temporarily locked due to too many failed login attempts.",
          });
        }
      }

      return res.status(401).json({ error: "Invalid credentials" });
    }

    if (user.failedLoginAttempts || user.lockUntil) {
      await users.updateOne(
        { _id: user._id },
        { $set: { failedLoginAttempts: 0, lockUntil: null } },
      );
    }

    const token = signToken(user);

    res.cookie("session_id", token, {
      httpOnly: true,
      secure: true,
      sameSite: "strict",
      maxAge: 15 * 60 * 1000,
    });

    return res.status(200).json({
      message: "Login successful",
      token,
      user: {
        id: String(user._id),
        username: user.username,
        role: user.role,
        email: user.email,
      },
    });
  } catch (_) {
    return res.status(500).json({ error: "Authentication service error" });
  }
}

router.post("/login", loginRateLimiter, handleLogin);

router.get("/profile", authenticate, async (req, res) => {
  try {
    const db = getDB();
    const user = await db.collection("users").findOne(
      { username: String(req.user.username) },
      {
        projection: { passwordHash: 0, failedLoginAttempts: 0, lockUntil: 0 },
      },
    );

    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }

    return res.status(200).json({
      user: {
        id: String(user._id),
        username: user.username,
        role: user.role,
        email: user.email,
      },
    });
  } catch (_) {
    return res.status(500).json({ error: "Unable to load profile" });
  }
});

module.exports = { router, handleLogin };

```

## NodeSentinel/demo-app/secure/routes/products.js

```javascript
const express = require('express');
const Joi = require('joi');
const { getDB } = require('../db');

const router = express.Router();

const productSearchSchema = Joi.object({
  q: Joi.string().trim().max(100).optional(),
});

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

router.get('/products/search', async (req, res) => {
  try {
    const { error, value } = productSearchSchema.validate(req.query, {
      convert: false,
    });

    if (error) {
      return res.status(400).json({ error: 'Invalid product search query' });
    }

    const db = getDB();
    let filter = {};

    if (value.q) {
      const safePattern = escapeRegex(value.q);
      filter = {
        $or: [
          { name: { $regex: safePattern, $options: 'i' } },
          { category: { $regex: safePattern, $options: 'i' } },
        ],
      };
    }

    const products = await db.collection('products').find(filter).toArray();

    return res.status(200).json({
      count: products.length,
      products: products.map((p) => ({
        id: String(p._id),
        sku: p.sku,
        name: p.name,
        category: p.category,
        price: p.price,
        inStock: p.inStock,
      })),
    });
  } catch (_) {
    return res.status(500).json({ error: 'Product search failed' });
  }
});

module.exports = router;

```

## NodeSentinel/demo-app/secure/routes/users.js

```javascript
const express = require('express');
const Joi = require('joi');
const { getDB } = require('../db');

const router = express.Router();

const userSearchSchema = Joi.object({
  name: Joi.string().trim().max(64).optional(),
  username: Joi.string().trim().max(64).optional(),
});

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

async function handleUserSearch(req, res) {
  try {
    const { error, value } = userSearchSchema.validate(req.query, {
      convert: false,
    });

    if (error) {
      return res.status(400).json({ error: 'Invalid search query parameter' });
    }

    const db = getDB();
    const rawName = value.name !== undefined ? value.name : value.username;
    const filter = rawName
      ? { username: { $regex: escapeRegex(rawName), $options: 'i' } }
      : {};

    const users = await db
      .collection('users')
      .find(filter, {
        projection: { passwordHash: 0, failedLoginAttempts: 0, lockUntil: 0 },
      })
      .toArray();

    return res.status(200).json({
      count: users.length,
      users: users.map((u) => ({
        id: String(u._id),
        username: u.username,
        role: u.role,
        email: u.email,
      })),
    });
  } catch (_) {
    return res.status(500).json({ error: 'User search failed' });
  }
}

router.get('/users/search', handleUserSearch);
router.get('/users', handleUserSearch);

module.exports = router;

```

## NodeSentinel/demo-app/secure/server.js

```javascript
const path = require('path');
const dotenv = require('dotenv');

dotenv.config({ path: path.join(__dirname, '.env') });
dotenv.config({ path: path.join(__dirname, '..', '.env') });

const express = require('express');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const cors = require('cors');
const mongoSanitize = require('express-mongo-sanitize');
const { connectDB, getDB } = require('./db');
const { router: authRouter, handleLogin } = require('./routes/auth');
const { loginRateLimiter } = require('./middleware/rateLimit');
const usersRouter = require('./routes/users');
const productsRouter = require('./routes/products');

const app = express();

app.disable('x-powered-by');

// Security headers: CSP, HSTS, X-Frame-Options, etc.
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
      },
    },
    frameguard: { action: 'deny' },
    hsts: {
      maxAge: 31536000,
      includeSubDomains: true,
    },
  })
);

// Explicit CORS allowlist (never reflects untrusted origins or combines '*' with credentials)
const allowedOrigins = (
  process.env.CORS_ALLOWED_ORIGINS || 'http://127.0.0.1:3002,http://localhost:3002'
)
  .split(',')
  .map((origin) => origin.trim())
  .filter(Boolean);

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(null, false);
    },
    credentials: true,
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
  })
);

app.use(express.json({ limit: '16kb' }));
app.use(express.urlencoded({ extended: false, limit: '16kb' }));
app.use(cookieParser());

// Strip MongoDB operator keys ($ and .) from req.body, req.query, and req.params
app.use(mongoSanitize({ allowDots: false }));

app.get('/', (req, res) => {
  res.cookie('session_id', 'hardened-guest-session', {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    maxAge: 15 * 60 * 1000,
  });

  res.status(200).json({
    app: 'NodeSentinel Demo App (Secure)',
    endpoints: [
      'GET /api/health',
      'POST /api/login',
      'GET /api/profile',
      'GET /api/users/search?name=...',
      'GET /api/products/search?q=...',
    ],
  });
});

app.get('/api/health', (req, res) => {
  let dbName = null;
  try {
    dbName = getDB().databaseName;
  } catch (_) {
    dbName = 'disconnected';
  }
  res.status(200).json({
    status: 'ok',
    variant: 'secure',
    database: dbName,
  });
});

// Mount API routes and rate-limited /login compatibility alias
app.use('/api', authRouter);
app.use('/api', usersRouter);
app.use('/api', productsRouter);
app.post('/login', loginRateLimiter, handleLogin);

const HOST = process.env.HOST || process.env.SECURE_HOST || '127.0.0.1';
const PORT = Number(process.env.PORT || process.env.SECURE_PORT || 3002);

async function start() {
  try {
    await connectDB();
    const server = app.listen(PORT, HOST, () => {
      console.log(`[secure] Server listening on http://${HOST}:${PORT}`);
    });
    return server;
  } catch (err) {
    console.error('[secure] Startup failed:', err.message);
    process.exit(1);
  }
}

if (require.main === module) {
  start();
}

module.exports = { app, start };

```

## NodeSentinel/demo-app/seed.js

```javascript
const path = require('path');
const dotenv = require('dotenv');
const bcrypt = require('bcryptjs');
const { MongoClient } = require('mongodb');

dotenv.config({ path: path.join(__dirname, '.env') });

const VULN_URI = process.env.VULN_MONGODB_URI || 'mongodb://127.0.0.1:27017/demo_vulnerable';
const SECURE_URI = process.env.SECURE_MONGODB_URI || 'mongodb://127.0.0.1:27017/demo_secure';

const SEED_USERS = [
  { username: 'admin', password: 'Admin@123', role: 'admin', email: 'admin@nodesentinel.local' },
  { username: 'alice', password: 'Alice@123', role: 'user', email: 'alice@nodesentinel.local' },
  { username: 'bob', password: 'Bob@123', role: 'user', email: 'bob@nodesentinel.local' },
];

const SEED_PRODUCTS = [
  { sku: 'NS-001', name: 'Mechanical Keyboard', category: 'Peripherals', price: 89.99, inStock: true },
  { sku: 'NS-002', name: 'USB-C Docking Station', category: 'Accessories', price: 119.50, inStock: true },
  { sku: 'NS-003', name: '27-Inch 4K Monitor', category: 'Displays', price: 349.00, inStock: true },
  { sku: 'NS-004', name: 'Ergonomic Wireless Mouse', category: 'Peripherals', price: 54.00, inStock: true },
  { sku: 'NS-005', name: 'Noise Cancelling Headphones', category: 'Audio', price: 199.99, inStock: true },
  { sku: 'NS-006', name: '1TB NVMe SSD', category: 'Storage', price: 94.99, inStock: true },
  { sku: 'NS-007', name: 'HD Conference Webcam', category: 'Peripherals', price: 69.95, inStock: true },
  { sku: 'NS-008', name: 'Laptop Aluminum Stand', category: 'Accessories', price: 39.00, inStock: true },
  { sku: 'NS-009', name: 'Wi-Fi 6E Mesh Router', category: 'Networking', price: 159.00, inStock: false },
  { sku: 'NS-010', name: 'USB Condenser Microphone', category: 'Audio', price: 129.00, inStock: true },
];

async function seedDatabase(uri, { hashPasswords }) {
  const client = new MongoClient(uri, { serverSelectionTimeoutMS: 5000 });
  try {
    await client.connect();
    const db = client.db();
    const usersCol = db.collection('users');
    const productsCol = db.collection('products');

    await usersCol.deleteMany({});
    await productsCol.deleteMany({});

    const userDocs = [];
    for (const u of SEED_USERS) {
      if (hashPasswords) {
        const passwordHash = await bcrypt.hash(u.password, 10);
        userDocs.push({
          username: u.username,
          passwordHash,
          role: u.role,
          email: u.email,
          failedLoginAttempts: 0,
          lockUntil: null,
          createdAt: new Date(),
        });
      } else {
        // Intentionally stores plaintext password in the vulnerable test database
        userDocs.push({
          username: u.username,
          password: u.password,
          role: u.role,
          email: u.email,
          createdAt: new Date(),
        });
      }
    }

    await usersCol.insertMany(userDocs);
    await usersCol.createIndex({ username: 1 }, { unique: true });

    await productsCol.insertMany(
      SEED_PRODUCTS.map((p) => ({ ...p, createdAt: new Date() }))
    );
    await productsCol.createIndex({ sku: 1 }, { unique: true });

    console.log(
      `[seed] Seeded '${db.databaseName}': ${userDocs.length} users, ${SEED_PRODUCTS.length} products.`
    );
  } finally {
    await client.close();
  }
}

async function main() {
  console.log('[seed] Seeding vulnerable and secure MongoDB databases...');
  await seedDatabase(VULN_URI, { hashPasswords: false });
  await seedDatabase(SECURE_URI, { hashPasswords: true });
  console.log('[seed] Done.');
}

main().catch((err) => {
  console.error('[seed] Failed to seed databases:', err.message);
  process.exit(1);
});

```

## NodeSentinel/demo-app/verify.js

```javascript
const crypto = require('crypto');

const { app: isolatedSecureApp } = require('./secure/server');
const {
  connectDB: connectIsolatedSecureDB,
  closeDB: closeIsolatedSecureDB,
} = require('./secure/db');

const VULN_URL = (process.env.VULN_URL || 'http://127.0.0.1:3001').replace(/\/$/, '');
const SECURE_URL = (process.env.SECURE_URL || 'http://127.0.0.1:3002').replace(/\/$/, '');

function b64url(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
  return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function signHs256(payload, secret) {
  const headerSeg = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadSeg = b64url(JSON.stringify(payload));
  const signingInput = `${headerSeg}.${payloadSeg}`;
  const sig = crypto.createHmac('sha256', secret).update(signingInput).digest();
  return `${signingInput}.${b64url(sig)}`;
}

function makeAlgNoneToken(payload) {
  const headerSeg = b64url(JSON.stringify({ alg: 'none', typ: 'JWT' }));
  const payloadSeg = b64url(JSON.stringify(payload));
  return `${headerSeg}.${payloadSeg}.`;
}

function getSetCookie(res) {
  if (typeof res.headers.getSetCookie === 'function') {
    const list = res.headers.getSetCookie();
    if (list && list.length) return list.join('; ');
  }
  return res.headers.get('set-cookie') || '';
}

function inspectCookieFlags(cookieHeader) {
  const lower = cookieHeader.toLowerCase();
  return {
    HttpOnly: lower.includes('httponly'),
    Secure: lower.includes('secure'),
    SameSite: lower.includes('samesite='),
  };
}

async function reqJson(baseUrl, path, { method = 'GET', headers = {}, body = undefined } = {}) {
  const init = {
    method,
    headers: { ...headers },
  };
  if (body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${path}`, init);
  let data = null;
  const text = await res.text();
  try {
    data = JSON.parse(text);
  } catch (_) {
    data = text;
  }
  return { status: res.status, headers: res.headers, setCookie: getSetCookie(res), data };
}


async function startIsolatedSecureApp() {
  await connectIsolatedSecureDB();

  const server = await new Promise((resolve, reject) => {
    const instance = isolatedSecureApp.listen(0, '127.0.0.1', () => {
      resolve(instance);
    });

    instance.once('error', reject);
  });

  const address = server.address();

  return {
    server,
    url: `http://127.0.0.1:${address.port}`,
  };
}

async function stopIsolatedSecureApp(server) {
  await new Promise((resolve, reject) => {
    server.close((error) => {
      if (error) reject(error);
      else resolve();
    });
  });

  await closeIsolatedSecureDB();
}


async function main() {
  const results = [];
  const record = (name, passed, details) => {
    results.push({ name, status: passed ? 'PASS' : 'FAIL', details });
  };

  // Health check
  const vHealth = await reqJson(VULN_URL, '/api/health');
  const sHealth = await reqJson(SECURE_URL, '/api/health');
  record(
    'Health check (:3001 & :3002)',
    vHealth.status === 200 && sHealth.status === 200,
    `vuln=${vHealth.status}(${vHealth.data && vHealth.data.database}), secure=${sHealth.status}(${sHealth.data && sHealth.data.database})`
  );

  // a. Normal login admin/Admin@123 on BOTH apps
  const vLogin = await reqJson(VULN_URL, '/api/login', {
    method: 'POST',
    body: { username: 'admin', password: 'Admin@123' },
  });
  const sLogin = await reqJson(SECURE_URL, '/api/login', {
    method: 'POST',
    body: { username: 'admin', password: 'Admin@123' },
  });
  record(
    'a. Normal login (admin/Admin@123)',
    vLogin.status === 200 &&
      Boolean(vLogin.data && vLogin.data.token) &&
      sLogin.status === 200 &&
      Boolean(sLogin.data && sLogin.data.token),
    `vuln=${vLogin.status} token=${Boolean(vLogin.data && vLogin.data.token)}, secure=${sLogin.status} token=${Boolean(sLogin.data && sLogin.data.token)}`
  );

  // f. Print Set-Cookie headers & check flags
  const vFlags = inspectCookieFlags(vLogin.setCookie);
  const sFlags = inspectCookieFlags(sLogin.setCookie);
  console.log('\n--- Set-Cookie Inspection ---');
  console.log(`[vulnerable :3001] Set-Cookie: ${vLogin.setCookie || '(none)'}`);
  console.log(`[vulnerable :3001] Flags: HttpOnly=${vFlags.HttpOnly}, Secure=${vFlags.Secure}, SameSite=${vFlags.SameSite}`);
  console.log(`[secure     :3002] Set-Cookie: ${sLogin.setCookie || '(none)'}`);
  console.log(`[secure     :3002] Flags: HttpOnly=${sFlags.HttpOnly}, Secure=${sFlags.Secure}, SameSite=${sFlags.SameSite}`);
  console.log('-----------------------------\n');

  record(
    'f. Set-Cookie security flags',
    Boolean(vLogin.setCookie) &&
      !vFlags.HttpOnly &&
      !vFlags.Secure &&
      !vFlags.SameSite &&
      Boolean(sLogin.setCookie) &&
      sFlags.HttpOnly &&
      sFlags.Secure &&
      sFlags.SameSite,
    `vuln(H=${vFlags.HttpOnly},S=${vFlags.Secure},SS=${vFlags.SameSite}) vs secure(H=${sFlags.HttpOnly},S=${sFlags.Secure},SS=${sFlags.SameSite})`
  );

  // b. NoSQL injection on /api/login: {$ne: null} and {$gt: ""}
  const nePayload = { username: 'admin', password: { $ne: null } };
  const vNe = await reqJson(VULN_URL, '/api/login', { method: 'POST', body: nePayload });
  const sNe = await reqJson(SECURE_URL, '/api/login', { method: 'POST', body: nePayload });
  record(
    'b1. NoSQL login ($ne: null)',
    vNe.status === 200 && Boolean(vNe.data && vNe.data.token) && (sNe.status === 400 || sNe.status === 401),
    `vuln=${vNe.status}, secure=${sNe.status}`
  );

  const gtPayload = { username: 'admin', password: { $gt: '' } };
  const vGt = await reqJson(VULN_URL, '/api/login', { method: 'POST', body: gtPayload });
  const sGt = await reqJson(SECURE_URL, '/api/login', { method: 'POST', body: gtPayload });
  record(
    'b2. NoSQL login ($gt: "")',
    vGt.status === 200 && Boolean(vGt.data && vGt.data.token) && (sGt.status === 400 || sGt.status === 401),
    `vuln=${vGt.status}, secure=${sGt.status}`
  );

  // c. Product search $where test
  const whereQuery = encodeURIComponent("') || true || ('");
  const vProdBase = await reqJson(VULN_URL, '/api/products/search?q=nonexistent_item_999');
  const vProdWhere = await reqJson(VULN_URL, `/api/products/search?q=${whereQuery}`);
  const sProdWhere = await reqJson(SECURE_URL, `/api/products/search?q=${whereQuery}`);
  record(
    'c. Products search ($where)',
    vProdBase.status === 200 &&
      vProdBase.data.count === 0 &&
      vProdWhere.status === 200 &&
      vProdWhere.data.count === 10 &&
      sProdWhere.status === 200 &&
      sProdWhere.data.count === 0,
    `vuln(baseline=${vProdBase.data && vProdBase.data.count}, where=${vProdWhere.data && vProdWhere.data.count}), secure(where=${sProdWhere.data && sProdWhere.data.count})`
  );

  // e. JWT checks (run before brute-force so rate limiter doesn't interfere with anything)
  const weakToken = signHs256({ sub: '1', username: 'admin', role: 'admin' }, 'secret123');
  const vWeakJwt = await reqJson(VULN_URL, '/api/profile', {
    headers: { Authorization: `Bearer ${weakToken}` },
  });
  const sWeakJwt = await reqJson(SECURE_URL, '/api/profile', {
    headers: { Authorization: `Bearer ${weakToken}` },
  });
  record(
    'e1. JWT weak secret ("secret123")',
    vWeakJwt.status === 200 && sWeakJwt.status === 401,
    `vuln=${vWeakJwt.status}, secure=${sWeakJwt.status}`
  );

  const noneToken = makeAlgNoneToken({ sub: '1', username: 'admin', role: 'admin' });
  const vNoneJwt = await reqJson(VULN_URL, '/api/profile', {
    headers: { Authorization: `Bearer ${noneToken}` },
  });
  const sNoneJwt = await reqJson(SECURE_URL, '/api/profile', {
    headers: { Authorization: `Bearer ${noneToken}` },
  });
  record(
    'e2. JWT alg:none acceptance/rejection',
    vNoneJwt.status === 200 && sNoneJwt.status === 401,
    `vuln=${vNoneJwt.status}, secure=${sNoneJwt.status}`
  );

  
  // d1. Account lockout: use an isolated app with a fresh rate limiter.
  let isolatedServer = null;

  try {
    const isolated = await startIsolatedSecureApp();
    isolatedServer = isolated.server;

    const lockoutStatuses = [];

    for (let i = 0; i < 5; i++) {
      const response = await reqJson(isolated.url, '/api/login', {
        method: 'POST',
        body: {
          username: 'bob',
          password: `WrongPass_${i}`,
        },
      });

      lockoutStatuses.push(response.status);
    }

    const accountLocked =
      lockoutStatuses.slice(0, 4).every((status) => status === 401) &&
      lockoutStatuses[4] === 423;

    record(
      'd1. Account lockout (5 wrong passwords)',
      accountLocked,
      `secure isolated app statuses=[${lockoutStatuses.join(',')}] (expected [401,401,401,401,423])`
    );
  } finally {
    if (isolatedServer) {
      await stopIsolatedSecureApp(isolatedServer);
    } else {
      await closeIsolatedSecureDB();
    }
  }

  // d2. Rate limiting: the normal secure server has already received
  // three login requests above. Its next two requests should be allowed,
  // and the third should be rejected with HTTP 429.
  const rateLimitStatuses = [];

  for (let i = 0; i < 3; i++) {
    const response = await reqJson(SECURE_URL, '/api/login', {
      method: 'POST',
      body: {
        username: 'rate-limit-probe',
        password: 'WrongPassword',
      },
    });

    rateLimitStatuses.push(response.status);
  }

  record(
    'd2. Login rate limiting (HTTP 429)',
    rateLimitStatuses[0] === 401 &&
      rateLimitStatuses[1] === 401 &&
      rateLimitStatuses[2] === 429,
    `secure statuses=[${rateLimitStatuses.join(',')}] (expected [401,401,429])`
  );


  // Print PASS/FAIL table
  console.log('Check                                    | Result | Details');
  console.log('-----------------------------------------+--------+--------------------------------------------------');
  for (const r of results) {
    console.log(`${r.name.padEnd(40)} | ${r.status.padEnd(6)} | ${r.details}`);
  }

  const failed = results.filter((r) => r.status !== 'PASS');
  console.log(`\nSummary: ${results.length - failed.length}/${results.length} checks passed.`);
  if (failed.length > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('Verification error:', err);
  process.exit(1);
});

```

## NodeSentinel/demo-app/vulnerable/db.js

```javascript
const { MongoClient } = require('mongodb');

const DEFAULT_URI = 'mongodb://127.0.0.1:27017/demo_vulnerable';

let client = null;
let db = null;

async function connectDB() {
  if (db) {
    return db;
  }

  const uri = process.env.MONGODB_URI || process.env.VULN_MONGODB_URI || DEFAULT_URI;
  client = new MongoClient(uri, { serverSelectionTimeoutMS: 5000 });
  await client.connect();
  db = client.db();
  console.log(`[vulnerable] Connected to MongoDB: ${db.databaseName}`);
  return db;
}

function getDB() {
  if (!db) {
    throw new Error('Database not connected. Call connectDB() first.');
  }
  return db;
}

async function closeDB() {
  if (client) {
    await client.close();
    client = null;
    db = null;
  }
}

module.exports = { connectDB, getDB, closeDB };

```

## NodeSentinel/demo-app/vulnerable/middleware/auth.js

```javascript
const jwt = require('jsonwebtoken');

// VULNERABILITY: Weak JWT Secret (guessable wordlist secret)
const JWT_SECRET = process.env.JWT_SECRET || process.env.VULN_JWT_SECRET || 'secret123';

function signToken(user) {
  const payload = {
    sub: String(user._id),
    username: user.username,
    role: user.role,
  };

  // VULNERABILITY: Missing JWT Expiry (no exp claim) & Weak HMAC Secret
  return jwt.sign(payload, JWT_SECRET, { algorithm: 'HS256' });
}

function decodeBase64UrlJson(segment) {
  const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  return JSON.parse(Buffer.from(padded, 'base64').toString('utf8'));
}

function authenticate(req, res, next) {
  const authHeader = req.headers.authorization || '';
  let token = null;

  if (authHeader.startsWith('Bearer ')) {
    token = authHeader.slice(7).trim();
  } else if (req.cookies && req.cookies.session_id) {
    token = req.cookies.session_id;
  }

  if (!token) {
    return res.status(401).json({ error: 'Authentication token required' });
  }

  try {
    const parts = token.split('.');
    if (parts.length !== 3) {
      return res.status(401).json({ error: 'Malformed token' });
    }

    const header = decodeBase64UrlJson(parts[0]);

    // VULNERABILITY: JWT alg:none Acceptance (accepts unsigned tokens without verifying signature)
    if (typeof header.alg === 'string' && header.alg.toLowerCase() === 'none') {
      req.user = decodeBase64UrlJson(parts[1]);
      return next();
    }

    req.user = jwt.verify(token, JWT_SECRET);
    return next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token', details: err.message });
  }
}

module.exports = { JWT_SECRET, signToken, authenticate };

```

## NodeSentinel/demo-app/vulnerable/package-lock.json

```json
{
  "name": "nodesentinel-demo-vulnerable",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "nodesentinel-demo-vulnerable",
      "version": "1.0.0",
      "dependencies": {
        "cookie-parser": "^1.4.7",
        "dotenv": "^16.4.7",
        "express": "^4.21.2",
        "jsonwebtoken": "^9.0.2",
        "mongodb": "^6.12.0"
      }
    },
    "node_modules/@mongodb-js/saslprep": {
      "version": "1.6.3",
      "resolved": "https://registry.npmjs.org/@mongodb-js/saslprep/-/saslprep-1.6.3.tgz",
      "integrity": "sha512-aHGFvT95c82CoQ7hb6qXpz8Hcc5PJb3ZtQ+P01QDBbyQday0mjcrJPeNJOHCgWe0pGX0zKmKP+1mWi/I/BCX9Q==",
      "license": "MIT",
      "dependencies": {
        "sparse-bitfield": "^3.0.3"
      }
    },
    "node_modules/@types/webidl-conversions": {
      "version": "7.0.3",
      "resolved": "https://registry.npmjs.org/@types/webidl-conversions/-/webidl-conversions-7.0.3.tgz",
      "integrity": "sha512-CiJJvcRtIgzadHCYXw7dqEnMNRjhGZlYK05Mj9OyktqV8uVT8fD2BFOB7S1uwBE3Kj2Z+4UyPmFw/Ixgw/LAlA==",
      "license": "MIT"
    },
    "node_modules/@types/whatwg-url": {
      "version": "11.0.5",
      "resolved": "https://registry.npmjs.org/@types/whatwg-url/-/whatwg-url-11.0.5.tgz",
      "integrity": "sha512-coYR071JRaHa+xoEvvYqvnIHaVqaYrLPbsufM9BF63HkwI5Lgmy2QR8Q5K/lYDYo5AK82wOvSOS0UsLTpTG7uQ==",
      "license": "MIT",
      "dependencies": {
        "@types/webidl-conversions": "*"
      }
    },
    "node_modules/accepts": {
      "version": "1.3.8",
      "resolved": "https://registry.npmjs.org/accepts/-/accepts-1.3.8.tgz",
      "integrity": "sha512-PYAthTa2m2VKxuvSD3DPC/Gy+U+sOA1LAuT8mkmRuvw+NACSaeXEQ+NHcVF7rONl6qcaxV3Uuemwawk+7+SJLw==",
      "license": "MIT",
      "dependencies": {
        "mime-types": "~2.1.34",
        "negotiator": "0.6.3"
      },
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/array-flatten": {
      "version": "1.1.1",
      "resolved": "https://registry.npmjs.org/array-flatten/-/array-flatten-1.1.1.tgz",
      "integrity": "sha512-PCVAQswWemu6UdxsDFFX/+gVeYqKAod3D3UVm91jHwynguOwAvYPhx8nNlM++NqRcK6CxxpUafjmhIdKiHibqg==",
      "license": "MIT"
    },
    "node_modules/body-parser": {
      "version": "1.20.9",
      "resolved": "https://registry.npmjs.org/body-parser/-/body-parser-1.20.9.tgz",
      "integrity": "sha512-FISIQxV5u91Y9gvuFq3q/tA/qTqLJn3AhRcEvyozyhJTh5OBFFtv827AdHU7Rbyct4r+Ba1/99oFa1Y3yuFsdw==",
      "license": "MIT",
      "dependencies": {
        "bytes": "~3.1.2",
        "content-type": "~1.0.5",
        "debug": "2.6.9",
        "depd": "2.0.0",
        "destroy": "~1.2.0",
        "http-errors": "~2.0.1",
        "iconv-lite": "~0.4.24",
        "on-finished": "~2.4.1",
        "qs": "~6.16.0",
        "raw-body": "~2.5.3",
        "type-is": "~1.6.18",
        "unpipe": "~1.0.0"
      },
      "engines": {
        "node": ">= 0.8",
        "npm": "1.2.8000 || >= 1.4.16"
      }
    },
    "node_modules/bson": {
      "version": "6.10.4",
      "resolved": "https://registry.npmjs.org/bson/-/bson-6.10.4.tgz",
      "integrity": "sha512-WIsKqkSC0ABoBJuT1LEX+2HEvNmNKKgnTAyd0fL8qzK4SH2i9NXg+t08YtdZp/V9IZ33cxe3iV4yM0qg8lMQng==",
      "license": "Apache-2.0",
      "engines": {
        "node": ">=16.20.1"
      }
    },
    "node_modules/buffer-equal-constant-time": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/buffer-equal-constant-time/-/buffer-equal-constant-time-1.0.1.tgz",
      "integrity": "sha512-zRpUiDwd/xk6ADqPMATG8vc9VPrkck7T07OIx0gnjmJAnHnTVXNQG3vfvWNuiZIkwu9KrKdA1iJKfsfTVxE6NA==",
      "license": "BSD-3-Clause"
    },
    "node_modules/bytes": {
      "version": "3.1.2",
      "resolved": "https://registry.npmjs.org/bytes/-/bytes-3.1.2.tgz",
      "integrity": "sha512-/Nf7TyzTx6S3yRJObOAV7956r8cr2+Oj8AC5dt8wSP3BQAoeX58NoHyCU8P8zGkNXStjTSi6fzO6F0pBdcYbEg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/call-bind-apply-helpers": {
      "version": "1.0.2",
      "resolved": "https://registry.npmjs.org/call-bind-apply-helpers/-/call-bind-apply-helpers-1.0.2.tgz",
      "integrity": "sha512-Sp1ablJ0ivDkSzjcaJdxEunN5/XvksFJ2sMBFfq6x0ryhQV/2b/KwFe21cMpmHtPOSij8K99/wSfoEuTObmuMQ==",
      "license": "MIT",
      "dependencies": {
        "es-errors": "^1.3.0",
        "function-bind": "^1.1.2"
      },
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/call-bound": {
      "version": "1.0.4",
      "resolved": "https://registry.npmjs.org/call-bound/-/call-bound-1.0.4.tgz",
      "integrity": "sha512-+ys997U96po4Kx/ABpBCqhA9EuxJaQWDQg7295H4hBphv3IZg0boBKuwYpt4YXp6MZ5AmZQnU/tyMTlRpaSejg==",
      "license": "MIT",
      "dependencies": {
        "call-bind-apply-helpers": "^1.0.2",
        "get-intrinsic": "^1.3.0"
      },
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/content-disposition": {
      "version": "0.5.4",
      "resolved": "https://registry.npmjs.org/content-disposition/-/content-disposition-0.5.4.tgz",
      "integrity": "sha512-FveZTNuGw04cxlAiWbzi6zTAL/lhehaWbTtgluJh4/E95DqMwTmha3KZN1aAWA8cFIhHzMZUvLevkw5Rqk+tSQ==",
      "license": "MIT",
      "dependencies": {
        "safe-buffer": "5.2.1"
      },
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/content-type": {
      "version": "1.0.5",
      "resolved": "https://registry.npmjs.org/content-type/-/content-type-1.0.5.tgz",
      "integrity": "sha512-nTjqfcBFEipKdXCv4YDQWCfmcLZKm81ldF0pAopTvyrFGVbcR6P/VAAd5G7N+0tTr8QqiU0tFadD6FK4NtJwOA==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/cookie": {
      "version": "0.7.2",
      "resolved": "https://registry.npmjs.org/cookie/-/cookie-0.7.2.tgz",
      "integrity": "sha512-yki5XnKuf750l50uGTllt6kKILY4nQ1eNIQatoXEByZ5dWgnKqbnqmTrBE5B4N7lrMJKQ2ytWMiTO2o0v6Ew/w==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/cookie-parser": {
      "version": "1.4.7",
      "resolved": "https://registry.npmjs.org/cookie-parser/-/cookie-parser-1.4.7.tgz",
      "integrity": "sha512-nGUvgXnotP3BsjiLX2ypbQnWoGUPIIfHQNZkkC668ntrzGWEZVW70HDEB1qnNGMicPje6EttlIgzo51YSwNQGw==",
      "license": "MIT",
      "dependencies": {
        "cookie": "0.7.2",
        "cookie-signature": "1.0.6"
      },
      "engines": {
        "node": ">= 0.8.0"
      }
    },
    "node_modules/cookie-signature": {
      "version": "1.0.6",
      "resolved": "https://registry.npmjs.org/cookie-signature/-/cookie-signature-1.0.6.tgz",
      "integrity": "sha512-QADzlaHc8icV8I7vbaJXJwod9HWYp8uCqf1xa4OfNu1T7JVxQIrUgOWtHdNDtPiywmFbiS12VjotIXLrKM3orQ==",
      "license": "MIT"
    },
    "node_modules/debug": {
      "version": "2.6.9",
      "resolved": "https://registry.npmjs.org/debug/-/debug-2.6.9.tgz",
      "integrity": "sha512-bC7ElrdJaJnPbAP+1EotYvqZsb3ecl5wi6Bfi6BJTUcNowp6cvspg0jXznRTKDjm/E7AdgFBVeAPVMNcKGsHMA==",
      "license": "MIT",
      "dependencies": {
        "ms": "2.0.0"
      }
    },
    "node_modules/depd": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/depd/-/depd-2.0.0.tgz",
      "integrity": "sha512-g7nH6P6dyDioJogAAGprGpCtVImJhpPk/roCzdb3fIh61/s/nPsfR6onyMwkCAR/OlC3yBC0lESvUoQEAssIrw==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/destroy": {
      "version": "1.2.0",
      "resolved": "https://registry.npmjs.org/destroy/-/destroy-1.2.0.tgz",
      "integrity": "sha512-2sJGJTaXIIaR1w4iJSNoN0hnMY7Gpc/n8D4qSCJw8QqFWXf7cuAgnEHxBpweaVcPevC2l3KpjYCx3NypQQgaJg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8",
        "npm": "1.2.8000 || >= 1.4.16"
      }
    },
    "node_modules/dotenv": {
      "version": "16.6.1",
      "resolved": "https://registry.npmjs.org/dotenv/-/dotenv-16.6.1.tgz",
      "integrity": "sha512-uBq4egWHTcTt33a72vpSG0z3HnPuIl6NqYcTrKEg2azoEyl2hpW0zqlxysq2pK9HlDIHyHyakeYaYnSAwd8bow==",
      "license": "BSD-2-Clause",
      "engines": {
        "node": ">=12"
      },
      "funding": {
        "url": "https://dotenvx.com"
      }
    },
    "node_modules/dunder-proto": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/dunder-proto/-/dunder-proto-1.0.1.tgz",
      "integrity": "sha512-KIN/nDJBQRcXw0MLVhZE9iQHmG68qAVIBg9CqmUYjmQIhgij9U5MFvrqkUL5FbtyyzZuOeOt0zdeRe4UY7ct+A==",
      "license": "MIT",
      "dependencies": {
        "call-bind-apply-helpers": "^1.0.1",
        "es-errors": "^1.3.0",
        "gopd": "^1.2.0"
      },
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/ecdsa-sig-formatter": {
      "version": "1.0.11",
      "resolved": "https://registry.npmjs.org/ecdsa-sig-formatter/-/ecdsa-sig-formatter-1.0.11.tgz",
      "integrity": "sha512-nagl3RYrbNv6kQkeJIpt6NJZy8twLB/2vtz6yN9Z4vRKHN4/QZJIEbqohALSgwKdnksuY3k5Addp5lg8sVoVcQ==",
      "license": "Apache-2.0",
      "dependencies": {
        "safe-buffer": "^5.0.1"
      }
    },
    "node_modules/ee-first": {
      "version": "1.1.1",
      "resolved": "https://registry.npmjs.org/ee-first/-/ee-first-1.1.1.tgz",
      "integrity": "sha512-WMwm9LhRUo+WUaRN+vRuETqG89IgZphVSNkdFgeb6sS/E4OrDIN7t48CAewSHXc6C8lefD8KKfr5vY61brQlow==",
      "license": "MIT"
    },
    "node_modules/encodeurl": {
      "version": "2.0.3",
      "resolved": "https://registry.npmjs.org/encodeurl/-/encodeurl-2.0.3.tgz",
      "integrity": "sha512-mIteYONiEfc4xWf2F1WXovh1c8npzS00vNeiUPdwFF+QlVJni+gNvpQltLMQhob8rew/bWWc/bGTuUr0EUGt0w==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8"
      },
      "funding": {
        "type": "opencollective",
        "url": "https://opencollective.com/express"
      }
    },
    "node_modules/es-define-property": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/es-define-property/-/es-define-property-1.0.1.tgz",
      "integrity": "sha512-e3nRfgfUZ4rNGL232gUgX06QNyyez04KdjFrF+LTRoOXmrOgFKDg4BCdsjW8EnT69eqdYGmRpJwiPVYNrCaW3g==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/es-errors": {
      "version": "1.3.0",
      "resolved": "https://registry.npmjs.org/es-errors/-/es-errors-1.3.0.tgz",
      "integrity": "sha512-Zf5H2Kxt2xjTvbJvP2ZWLEICxA6j+hAmMzIlypy4xcBg1vKVnx89Wy0GbS+kf5cwCVFFzdCFh2XSCFNULS6csw==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/es-object-atoms": {
      "version": "1.1.2",
      "resolved": "https://registry.npmjs.org/es-object-atoms/-/es-object-atoms-1.1.2.tgz",
      "integrity": "sha512-HWcBoN6NileqtSydK2FqHbS/LoDd2pqrnQHLyJzBj4kOp/ky2MWMN694xOfkK8/SnUsW2DH7EfyVlydKCsm1Zw==",
      "license": "MIT",
      "dependencies": {
        "es-errors": "^1.3.0"
      },
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/escape-html": {
      "version": "1.0.3",
      "resolved": "https://registry.npmjs.org/escape-html/-/escape-html-1.0.3.tgz",
      "integrity": "sha512-NiSupZ4OeuGwr68lGIeym/ksIZMJodUGOSCZ/FSnTxcrekbvqrgdUxlJOMpijaKZVjAJrWrGs/6Jy8OMuyj9ow==",
      "license": "MIT"
    },
    "node_modules/etag": {
      "version": "1.8.1",
      "resolved": "https://registry.npmjs.org/etag/-/etag-1.8.1.tgz",
      "integrity": "sha512-aIL5Fx7mawVa300al2BnEE4iNvo1qETxLrPI/o05L7z6go7fCw1J6EQmbK4FmJ2AS7kgVF/KEZWufBfdClMcPg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/express": {
      "version": "4.22.3",
      "resolved": "https://registry.npmjs.org/express/-/express-4.22.3.tgz",
      "integrity": "sha512-Bdcs4+3qlpVlx2NRn6fgX2Ue2/gGRaPeawebgclM0ERSCqDpA+owF1fdPwjJUTAJWMTuAaxjDf+hzb0/4eKvvw==",
      "license": "MIT",
      "dependencies": {
        "accepts": "~1.3.8",
        "array-flatten": "1.1.1",
        "body-parser": "~1.20.5",
        "content-disposition": "~0.5.4",
        "content-type": "~1.0.4",
        "cookie": "~0.7.1",
        "cookie-signature": "~1.0.6",
        "debug": "2.6.9",
        "depd": "2.0.0",
        "encodeurl": "~2.0.0",
        "escape-html": "~1.0.3",
        "etag": "~1.8.1",
        "finalhandler": "~1.3.1",
        "fresh": "~0.5.2",
        "http-errors": "~2.0.0",
        "merge-descriptors": "1.0.3",
        "methods": "~1.1.2",
        "on-finished": "~2.4.1",
        "parseurl": "~1.3.3",
        "path-to-regexp": "~0.1.13",
        "proxy-addr": "~2.0.7",
        "qs": "~6.16.0",
        "range-parser": "~1.2.1",
        "safe-buffer": "5.2.1",
        "send": "~0.19.0",
        "serve-static": "~1.16.2",
        "setprototypeof": "1.2.0",
        "statuses": "~2.0.1",
        "type-is": "~1.6.18",
        "utils-merge": "1.0.1",
        "vary": "~1.1.2"
      },
      "engines": {
        "node": ">= 0.10.0"
      },
      "funding": {
        "type": "opencollective",
        "url": "https://opencollective.com/express"
      }
    },
    "node_modules/finalhandler": {
      "version": "1.3.2",
      "resolved": "https://registry.npmjs.org/finalhandler/-/finalhandler-1.3.2.tgz",
      "integrity": "sha512-aA4RyPcd3badbdABGDuTXCMTtOneUCAYH/gxoYRTZlIJdF0YPWuGqiAsIrhNnnqdXGswYk6dGujem4w80UJFhg==",
      "license": "MIT",
      "dependencies": {
        "debug": "2.6.9",
        "encodeurl": "~2.0.0",
        "escape-html": "~1.0.3",
        "on-finished": "~2.4.1",
        "parseurl": "~1.3.3",
        "statuses": "~2.0.2",
        "unpipe": "~1.0.0"
      },
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/forwarded": {
      "version": "0.2.0",
      "resolved": "https://registry.npmjs.org/forwarded/-/forwarded-0.2.0.tgz",
      "integrity": "sha512-buRG0fpBtRHSTCOASe6hD258tEubFoRLb4ZNA6NxMVHNw2gOcwHo9wyablzMzOA5z9xA9L1KNjk/Nt6MT9aYow==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/fresh": {
      "version": "0.5.2",
      "resolved": "https://registry.npmjs.org/fresh/-/fresh-0.5.2.tgz",
      "integrity": "sha512-zJ2mQYM18rEFOudeV4GShTGIQ7RbzA7ozbU9I/XBpm7kqgMywgmylMwXHxZJmkVoYkna9d2pVXVXPdYTP9ej8Q==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/function-bind": {
      "version": "1.1.2",
      "resolved": "https://registry.npmjs.org/function-bind/-/function-bind-1.1.2.tgz",
      "integrity": "sha512-7XHNxH7qX9xG5mIwxkhumTox/MIRNcOgDrxWsMt2pAr23WHp6MrRlN7FBSFpCpr+oVO0F744iUgR82nJMfG2SA==",
      "license": "MIT",
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/get-intrinsic": {
      "version": "1.3.0",
      "resolved": "https://registry.npmjs.org/get-intrinsic/-/get-intrinsic-1.3.0.tgz",
      "integrity": "sha512-9fSjSaos/fRIVIp+xSJlE6lfwhES7LNtKaCBIamHsjr2na1BiABJPo0mOjjz8GJDURarmCPGqaiVg5mfjb98CQ==",
      "license": "MIT",
      "dependencies": {
        "call-bind-apply-helpers": "^1.0.2",
        "es-define-property": "^1.0.1",
        "es-errors": "^1.3.0",
        "es-object-atoms": "^1.1.1",
        "function-bind": "^1.1.2",
        "get-proto": "^1.0.1",
        "gopd": "^1.2.0",
        "has-symbols": "^1.1.0",
        "hasown": "^2.0.2",
        "math-intrinsics": "^1.1.0"
      },
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/get-proto": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/get-proto/-/get-proto-1.0.1.tgz",
      "integrity": "sha512-sTSfBjoXBp89JvIKIefqw7U2CCebsc74kiY6awiGogKtoSGbgjYE/G/+l9sF3MWFPNc9IcoOC4ODfKHfxFmp0g==",
      "license": "MIT",
      "dependencies": {
        "dunder-proto": "^1.0.1",
        "es-object-atoms": "^1.0.0"
      },
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/gopd": {
      "version": "1.2.0",
      "resolved": "https://registry.npmjs.org/gopd/-/gopd-1.2.0.tgz",
      "integrity": "sha512-ZUKRh6/kUFoAiTAtTYPZJ3hw9wNxx+BIBOijnlG9PnrJsCcSjs1wyyD6vJpaYtgnzDrKYRSqf3OO6Rfa93xsRg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/has-symbols": {
      "version": "1.1.0",
      "resolved": "https://registry.npmjs.org/has-symbols/-/has-symbols-1.1.0.tgz",
      "integrity": "sha512-1cDNdwJ2Jaohmb3sg4OmKaMBwuC48sYni5HUw2DvsC8LjGTLK9h+eb1X6RyuOHe4hT0ULCW68iomhjUoKUqlPQ==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/hasown": {
      "version": "2.0.4",
      "resolved": "https://registry.npmjs.org/hasown/-/hasown-2.0.4.tgz",
      "integrity": "sha512-T2UbfbBEF32wiepXIsMlTW9+dDYC6wMh/t/vYA4tuOMKqWz/n3vr1NFSxQiyP+zk2mXsoMA/i/7qV6LKut1t1A==",
      "license": "MIT",
      "dependencies": {
        "function-bind": "^1.1.2"
      },
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/http-errors": {
      "version": "2.0.1",
      "resolved": "https://registry.npmjs.org/http-errors/-/http-errors-2.0.1.tgz",
      "integrity": "sha512-4FbRdAX+bSdmo4AUFuS0WNiPz8NgFt+r8ThgNWmlrjQjt1Q7ZR9+zTlce2859x4KSXrwIsaeTqDoKQmtP8pLmQ==",
      "license": "MIT",
      "dependencies": {
        "depd": "~2.0.0",
        "inherits": "~2.0.4",
        "setprototypeof": "~1.2.0",
        "statuses": "~2.0.2",
        "toidentifier": "~1.0.1"
      },
      "engines": {
        "node": ">= 0.8"
      },
      "funding": {
        "type": "opencollective",
        "url": "https://opencollective.com/express"
      }
    },
    "node_modules/iconv-lite": {
      "version": "0.4.24",
      "resolved": "https://registry.npmjs.org/iconv-lite/-/iconv-lite-0.4.24.tgz",
      "integrity": "sha512-v3MXnZAcvnywkTUEZomIActle7RXXeedOR31wwl7VlyoXO4Qi9arvSenNQWne1TcRwhCL1HwLI21bEqdpj8/rA==",
      "license": "MIT",
      "dependencies": {
        "safer-buffer": ">= 2.1.2 < 3"
      },
      "engines": {
        "node": ">=0.10.0"
      }
    },
    "node_modules/inherits": {
      "version": "2.0.4",
      "resolved": "https://registry.npmjs.org/inherits/-/inherits-2.0.4.tgz",
      "integrity": "sha512-k/vGaX4/Yla3WzyMCvTQOXYeIHvqOKtnqBduzTHpzpQZzAskKMhZ2K+EnBiSM9zGSoIFeMpXKxa4dYeZIQqewQ==",
      "license": "ISC"
    },
    "node_modules/ipaddr.js": {
      "version": "1.9.1",
      "resolved": "https://registry.npmjs.org/ipaddr.js/-/ipaddr.js-1.9.1.tgz",
      "integrity": "sha512-0KI/607xoxSToH7GjN1FfSbLoU0+btTicjsQSWQlh/hZykN8KpmMf7uYwPW3R+akZ6R/w18ZlXSHBYXiYUPO3g==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.10"
      }
    },
    "node_modules/jsonwebtoken": {
      "version": "9.0.3",
      "resolved": "https://registry.npmjs.org/jsonwebtoken/-/jsonwebtoken-9.0.3.tgz",
      "integrity": "sha512-MT/xP0CrubFRNLNKvxJ2BYfy53Zkm++5bX9dtuPbqAeQpTVe0MQTFhao8+Cp//EmJp244xt6Drw/GVEGCUj40g==",
      "license": "MIT",
      "dependencies": {
        "jws": "^4.0.1",
        "lodash.includes": "^4.3.0",
        "lodash.isboolean": "^3.0.3",
        "lodash.isinteger": "^4.0.4",
        "lodash.isnumber": "^3.0.3",
        "lodash.isplainobject": "^4.0.6",
        "lodash.isstring": "^4.0.1",
        "lodash.once": "^4.0.0",
        "ms": "^2.1.1",
        "semver": "^7.5.4"
      },
      "engines": {
        "node": ">=12",
        "npm": ">=6"
      }
    },
    "node_modules/jsonwebtoken/node_modules/ms": {
      "version": "2.1.3",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
      "integrity": "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==",
      "license": "MIT"
    },
    "node_modules/jwa": {
      "version": "2.0.1",
      "resolved": "https://registry.npmjs.org/jwa/-/jwa-2.0.1.tgz",
      "integrity": "sha512-hRF04fqJIP8Abbkq5NKGN0Bbr3JxlQ+qhZufXVr0DvujKy93ZCbXZMHDL4EOtodSbCWxOqR8MS1tXA5hwqCXDg==",
      "license": "MIT",
      "dependencies": {
        "buffer-equal-constant-time": "^1.0.1",
        "ecdsa-sig-formatter": "1.0.11",
        "safe-buffer": "^5.0.1"
      }
    },
    "node_modules/jws": {
      "version": "4.0.1",
      "resolved": "https://registry.npmjs.org/jws/-/jws-4.0.1.tgz",
      "integrity": "sha512-EKI/M/yqPncGUUh44xz0PxSidXFr/+r0pA70+gIYhjv+et7yxM+s29Y+VGDkovRofQem0fs7Uvf4+YmAdyRduA==",
      "license": "MIT",
      "dependencies": {
        "jwa": "^2.0.1",
        "safe-buffer": "^5.0.1"
      }
    },
    "node_modules/lodash.includes": {
      "version": "4.3.0",
      "resolved": "https://registry.npmjs.org/lodash.includes/-/lodash.includes-4.3.0.tgz",
      "integrity": "sha512-W3Bx6mdkRTGtlJISOvVD/lbqjTlPPUDTMnlXZFnVwi9NKJ6tiAk6LVdlhZMm17VZisqhKcgzpO5Wz91PCt5b0w==",
      "license": "MIT"
    },
    "node_modules/lodash.isboolean": {
      "version": "3.0.3",
      "resolved": "https://registry.npmjs.org/lodash.isboolean/-/lodash.isboolean-3.0.3.tgz",
      "integrity": "sha512-Bz5mupy2SVbPHURB98VAcw+aHh4vRV5IPNhILUCsOzRmsTmSQ17jIuqopAentWoehktxGd9e/hbIXq980/1QJg==",
      "license": "MIT"
    },
    "node_modules/lodash.isinteger": {
      "version": "4.0.4",
      "resolved": "https://registry.npmjs.org/lodash.isinteger/-/lodash.isinteger-4.0.4.tgz",
      "integrity": "sha512-DBwtEWN2caHQ9/imiNeEA5ys1JoRtRfY3d7V9wkqtbycnAmTvRRmbHKDV4a0EYc678/dia0jrte4tjYwVBaZUA==",
      "license": "MIT"
    },
    "node_modules/lodash.isnumber": {
      "version": "3.0.3",
      "resolved": "https://registry.npmjs.org/lodash.isnumber/-/lodash.isnumber-3.0.3.tgz",
      "integrity": "sha512-QYqzpfwO3/CWf3XP+Z+tkQsfaLL/EnUlXWVkIk5FUPc4sBdTehEqZONuyRt2P67PXAk+NXmTBcc97zw9t1FQrw==",
      "license": "MIT"
    },
    "node_modules/lodash.isplainobject": {
      "version": "4.0.6",
      "resolved": "https://registry.npmjs.org/lodash.isplainobject/-/lodash.isplainobject-4.0.6.tgz",
      "integrity": "sha512-oSXzaWypCMHkPC3NvBEaPHf0KsA5mvPrOPgQWDsbg8n7orZ290M0BmC/jgRZ4vcJ6DTAhjrsSYgdsW/F+MFOBA==",
      "license": "MIT"
    },
    "node_modules/lodash.isstring": {
      "version": "4.0.1",
      "resolved": "https://registry.npmjs.org/lodash.isstring/-/lodash.isstring-4.0.1.tgz",
      "integrity": "sha512-0wJxfxH1wgO3GrbuP+dTTk7op+6L41QCXbGINEmD+ny/G/eCqGzxyCsh7159S+mgDDcoarnBw6PC1PS5+wUGgw==",
      "license": "MIT"
    },
    "node_modules/lodash.once": {
      "version": "4.1.1",
      "resolved": "https://registry.npmjs.org/lodash.once/-/lodash.once-4.1.1.tgz",
      "integrity": "sha512-Sb487aTOCr9drQVL8pIxOzVhafOjZN9UU54hiN8PU3uAiSV7lx1yYNpbNmex2PK6dSJoNTSJUUswT651yww3Mg==",
      "license": "MIT"
    },
    "node_modules/math-intrinsics": {
      "version": "1.1.0",
      "resolved": "https://registry.npmjs.org/math-intrinsics/-/math-intrinsics-1.1.0.tgz",
      "integrity": "sha512-/IXtbwEk5HTPyEwyKX6hGkYXxM9nbj64B+ilVJnC/R6B0pH5G4V3b0pVbL7DBj4tkhBAppbQUlf6F6Xl9LHu1g==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.4"
      }
    },
    "node_modules/media-typer": {
      "version": "0.3.0",
      "resolved": "https://registry.npmjs.org/media-typer/-/media-typer-0.3.0.tgz",
      "integrity": "sha512-dq+qelQ9akHpcOl/gUVRTxVIOkAJ1wR3QAvb4RsVjS8oVoFjDGTc679wJYmUmknUF5HwMLOgb5O+a3KxfWapPQ==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/memory-pager": {
      "version": "1.5.0",
      "resolved": "https://registry.npmjs.org/memory-pager/-/memory-pager-1.5.0.tgz",
      "integrity": "sha512-ZS4Bp4r/Zoeq6+NLJpP+0Zzm0pR8whtGPf1XExKLJBAczGMnSi3It14OiNCStjQjM6NU1okjQGSxgEZN8eBYKg==",
      "license": "MIT"
    },
    "node_modules/merge-descriptors": {
      "version": "1.0.3",
      "resolved": "https://registry.npmjs.org/merge-descriptors/-/merge-descriptors-1.0.3.tgz",
      "integrity": "sha512-gaNvAS7TZ897/rVaZ0nMtAyxNyi/pdbjbAwUpFQpN70GqnVfOiXpeUUMKRBmzXaSQ8DdTX4/0ms62r2K+hE6mQ==",
      "license": "MIT",
      "funding": {
        "url": "https://github.com/sponsors/sindresorhus"
      }
    },
    "node_modules/methods": {
      "version": "1.1.2",
      "resolved": "https://registry.npmjs.org/methods/-/methods-1.1.2.tgz",
      "integrity": "sha512-iclAHeNqNm68zFtnZ0e+1L2yUIdvzNoauKU4WBA3VvH/vPFieF7qfRlwUZU+DA9P9bPXIS90ulxoUoCH23sV2w==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/mime": {
      "version": "1.6.0",
      "resolved": "https://registry.npmjs.org/mime/-/mime-1.6.0.tgz",
      "integrity": "sha512-x0Vn8spI+wuJ1O6S7gnbaQg8Pxh4NNHb7KSINmEWKiPE4RKOplvijn+NkmYmmRgP68mc70j2EbeTFRsrswaQeg==",
      "license": "MIT",
      "bin": {
        "mime": "cli.js"
      },
      "engines": {
        "node": ">=4"
      }
    },
    "node_modules/mime-db": {
      "version": "1.52.0",
      "resolved": "https://registry.npmjs.org/mime-db/-/mime-db-1.52.0.tgz",
      "integrity": "sha512-sPU4uV7dYlvtWJxwwxHD0PuihVNiE7TyAbQ5SWxDCB9mUYvOgroQOwYQQOKPJ8CIbE+1ETVlOoK1UC2nU3gYvg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/mime-types": {
      "version": "2.1.35",
      "resolved": "https://registry.npmjs.org/mime-types/-/mime-types-2.1.35.tgz",
      "integrity": "sha512-ZDY+bPm5zTTF+YpCrAU9nK0UgICYPT0QtT1NZWFv4s++TNkcgVaT0g6+4R2uI4MjQjzysHB1zxuWL50hzaeXiw==",
      "license": "MIT",
      "dependencies": {
        "mime-db": "1.52.0"
      },
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/mongodb": {
      "version": "6.22.0",
      "resolved": "https://registry.npmjs.org/mongodb/-/mongodb-6.22.0.tgz",
      "integrity": "sha512-k9YPpPXZEVyT4kjglCen99LCDToxzM+R89x3cMp8kSWb1gnXDvrsEJQh3FQ4t4jS9+ZA4yBOojHNS1oAB5qwQg==",
      "license": "Apache-2.0",
      "dependencies": {
        "@mongodb-js/saslprep": "^1.3.0",
        "bson": "^6.10.4",
        "mongodb-connection-string-url": "^3.0.2"
      },
      "engines": {
        "node": ">=16.20.1"
      },
      "peerDependencies": {
        "@aws-sdk/credential-providers": "^3.188.0",
        "@mongodb-js/zstd": "^1.1.0 || ^2.0.0",
        "gcp-metadata": "^5.2.0",
        "kerberos": "^2.0.1",
        "mongodb-client-encryption": ">=6.0.0 <7",
        "snappy": "^7.3.2",
        "socks": "^2.7.1"
      },
      "peerDependenciesMeta": {
        "@aws-sdk/credential-providers": {
          "optional": true
        },
        "@mongodb-js/zstd": {
          "optional": true
        },
        "gcp-metadata": {
          "optional": true
        },
        "kerberos": {
          "optional": true
        },
        "mongodb-client-encryption": {
          "optional": true
        },
        "snappy": {
          "optional": true
        },
        "socks": {
          "optional": true
        }
      }
    },
    "node_modules/mongodb-connection-string-url": {
      "version": "3.0.2",
      "resolved": "https://registry.npmjs.org/mongodb-connection-string-url/-/mongodb-connection-string-url-3.0.2.tgz",
      "integrity": "sha512-rMO7CGo/9BFwyZABcKAWL8UJwH/Kc2x0g72uhDWzG48URRax5TCIcJ7Rc3RZqffZzO/Gwff/jyKwCU9TN8gehA==",
      "license": "Apache-2.0",
      "dependencies": {
        "@types/whatwg-url": "^11.0.2",
        "whatwg-url": "^14.1.0 || ^13.0.0"
      }
    },
    "node_modules/ms": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.0.0.tgz",
      "integrity": "sha512-Tpp60P6IUJDTuOq/5Z8cdskzJujfwqfOTkrwIwj7IRISpnkJnT6SyJ4PCPnGMoFjC9ddhal5KVIYtAt97ix05A==",
      "license": "MIT"
    },
    "node_modules/negotiator": {
      "version": "0.6.3",
      "resolved": "https://registry.npmjs.org/negotiator/-/negotiator-0.6.3.tgz",
      "integrity": "sha512-+EUsqGPLsM+j/zdChZjsnX51g4XrHFOIXwfnCVPGlQk/k5giakcKsuxCObBRu6DSm9opw/O6slWbJdghQM4bBg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/object-inspect": {
      "version": "1.14.0",
      "resolved": "https://registry.npmjs.org/object-inspect/-/object-inspect-1.14.0.tgz",
      "integrity": "sha512-IVgHNlp/jwQX271+Xzoq9LZNTWXxZK+cEOrGBOBxXNbn7fapnZ+Ts6TVMgNOuAezwG2wdtnMX97tTPK6VEnuOQ==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/on-finished": {
      "version": "2.4.2",
      "resolved": "https://registry.npmjs.org/on-finished/-/on-finished-2.4.2.tgz",
      "integrity": "sha512-ATWUv387i+nLD49EiDoOft5scf32Vsdz3ktrQJG9bi7jRFmaXTssvyvj1EmeKVVgvesbqUtvQQvaS2TpTukAZQ==",
      "license": "MIT",
      "dependencies": {
        "ee-first": "1.1.1"
      },
      "engines": {
        "node": ">= 0.8"
      },
      "funding": {
        "type": "opencollective",
        "url": "https://opencollective.com/express"
      }
    },
    "node_modules/parseurl": {
      "version": "1.3.3",
      "resolved": "https://registry.npmjs.org/parseurl/-/parseurl-1.3.3.tgz",
      "integrity": "sha512-CiyeOxFT/JZyN5m0z9PfXw4SCBJ6Sygz1Dpl0wqjlhDEGGBP1GnsUVEL0p63hoG1fcj3fHynXi9NYO4nWOL+qQ==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/path-to-regexp": {
      "version": "0.1.13",
      "resolved": "https://registry.npmjs.org/path-to-regexp/-/path-to-regexp-0.1.13.tgz",
      "integrity": "sha512-A/AGNMFN3c8bOlvV9RreMdrv7jsmF9XIfDeCd87+I8RNg6s78BhJxMu69NEMHBSJFxKidViTEdruRwEk/WIKqA==",
      "license": "MIT"
    },
    "node_modules/proxy-addr": {
      "version": "2.0.8",
      "resolved": "https://registry.npmjs.org/proxy-addr/-/proxy-addr-2.0.8.tgz",
      "integrity": "sha512-5nnx0yGyVUcY6t9RnWcARWtwT9F1D8O9rt08htPvnd49W1IgZtmLkhu9WfMzQj1cFxjHIO6connUNVW5k7AVyQ==",
      "license": "MIT",
      "dependencies": {
        "forwarded": "0.2.0",
        "ipaddr.js": "1.9.1"
      },
      "engines": {
        "node": ">= 0.10"
      },
      "funding": {
        "type": "opencollective",
        "url": "https://opencollective.com/express"
      }
    },
    "node_modules/punycode": {
      "version": "2.3.1",
      "resolved": "https://registry.npmjs.org/punycode/-/punycode-2.3.1.tgz",
      "integrity": "sha512-vYt7UD1U9Wg6138shLtLOvdAu+8DsC/ilFtEVHcH+wydcSpNE20AfSOduf6MkRFahL5FY7X1oU7nKVZFtfq8Fg==",
      "license": "MIT",
      "engines": {
        "node": ">=6"
      }
    },
    "node_modules/qs": {
      "version": "6.16.2",
      "resolved": "https://registry.npmjs.org/qs/-/qs-6.16.2.tgz",
      "integrity": "sha512-VYdnB5S7/0IeXzBacUtwNAaM6d7Y/PgYnNC7bJCI6meqA/OgnsQbZMtVW8Dt2D1PHgbHGtYmhSoEIgvt7xZ2ZA==",
      "license": "BSD-3-Clause",
      "dependencies": {
        "es-define-property": "^1.0.1",
        "side-channel": "^1.1.1"
      },
      "engines": {
        "node": ">=0.6"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/range-parser": {
      "version": "1.2.1",
      "resolved": "https://registry.npmjs.org/range-parser/-/range-parser-1.2.1.tgz",
      "integrity": "sha512-Hrgsx+orqoygnmhFbKaHE6c296J+HTAQXoxEF6gNupROmmGJRoyzfG3ccAveqCBrwr/2yxQ5BVd/GTl5agOwSg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/raw-body": {
      "version": "2.5.3",
      "resolved": "https://registry.npmjs.org/raw-body/-/raw-body-2.5.3.tgz",
      "integrity": "sha512-s4VSOf6yN0rvbRZGxs8Om5CWj6seneMwK3oDb4lWDH0UPhWcxwOWw5+qk24bxq87szX1ydrwylIOp2uG1ojUpA==",
      "license": "MIT",
      "dependencies": {
        "bytes": "~3.1.2",
        "http-errors": "~2.0.1",
        "iconv-lite": "~0.4.24",
        "unpipe": "~1.0.0"
      },
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/safe-buffer": {
      "version": "5.2.1",
      "resolved": "https://registry.npmjs.org/safe-buffer/-/safe-buffer-5.2.1.tgz",
      "integrity": "sha512-rp3So07KcdmmKbGvgaNxQSJr7bGVSVk5S9Eq1F+ppbRo70+YeaDxkw5Dd8NPN+GD6bjnYm2VuPuCXmpuYvmCXQ==",
      "funding": [
        {
          "type": "github",
          "url": "https://github.com/sponsors/feross"
        },
        {
          "type": "patreon",
          "url": "https://www.patreon.com/feross"
        },
        {
          "type": "consulting",
          "url": "https://feross.org/support"
        }
      ],
      "license": "MIT"
    },
    "node_modules/safer-buffer": {
      "version": "2.1.2",
      "resolved": "https://registry.npmjs.org/safer-buffer/-/safer-buffer-2.1.2.tgz",
      "integrity": "sha512-YZo3K82SD7Riyi0E1EQPojLz7kpepnSQI9IyPbHHg1XXXevb5dJI7tpyN2ADxGcQbHG7vcyRHk0cbwqcQriUtg==",
      "license": "MIT"
    },
    "node_modules/semver": {
      "version": "7.8.6",
      "resolved": "https://registry.npmjs.org/semver/-/semver-7.8.6.tgz",
      "integrity": "sha512-9lpSSU4Mly3mrtruwLs1eLK6+gzbzqeBFwRNjIjE+9LuDpWdYctrQlQ3ej1Ilgi7gknpsTRnPoLP8DpCHqHIJw==",
      "license": "ISC",
      "bin": {
        "semver": "bin/semver.js"
      },
      "engines": {
        "node": ">=10"
      }
    },
    "node_modules/send": {
      "version": "0.19.2",
      "resolved": "https://registry.npmjs.org/send/-/send-0.19.2.tgz",
      "integrity": "sha512-VMbMxbDeehAxpOtWJXlcUS5E8iXh6QmN+BkRX1GARS3wRaXEEgzCcB10gTQazO42tpNIya8xIyNx8fll1OFPrg==",
      "license": "MIT",
      "dependencies": {
        "debug": "2.6.9",
        "depd": "2.0.0",
        "destroy": "1.2.0",
        "encodeurl": "~2.0.0",
        "escape-html": "~1.0.3",
        "etag": "~1.8.1",
        "fresh": "~0.5.2",
        "http-errors": "~2.0.1",
        "mime": "1.6.0",
        "ms": "2.1.3",
        "on-finished": "~2.4.1",
        "range-parser": "~1.2.1",
        "statuses": "~2.0.2"
      },
      "engines": {
        "node": ">= 0.8.0"
      }
    },
    "node_modules/send/node_modules/ms": {
      "version": "2.1.3",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
      "integrity": "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==",
      "license": "MIT"
    },
    "node_modules/serve-static": {
      "version": "1.16.3",
      "resolved": "https://registry.npmjs.org/serve-static/-/serve-static-1.16.3.tgz",
      "integrity": "sha512-x0RTqQel6g5SY7Lg6ZreMmsOzncHFU7nhnRWkKgWuMTu5NN0DR5oruckMqRvacAN9d5w6ARnRBXl9xhDCgfMeA==",
      "license": "MIT",
      "dependencies": {
        "encodeurl": "~2.0.0",
        "escape-html": "~1.0.3",
        "parseurl": "~1.3.3",
        "send": "~0.19.1"
      },
      "engines": {
        "node": ">= 0.8.0"
      }
    },
    "node_modules/setprototypeof": {
      "version": "1.2.0",
      "resolved": "https://registry.npmjs.org/setprototypeof/-/setprototypeof-1.2.0.tgz",
      "integrity": "sha512-E5LDX7Wrp85Kil5bhZv46j8jOeboKq5JMmYM3gVGdGH8xFpPWXUMsNrlODCrkoxMEeNi/XZIwuRvY4XNwYMJpw==",
      "license": "ISC"
    },
    "node_modules/side-channel": {
      "version": "1.1.1",
      "resolved": "https://registry.npmjs.org/side-channel/-/side-channel-1.1.1.tgz",
      "integrity": "sha512-6x6dK6zJdpTzF4sQeNYxwtvBzf6Eg4GtlesS94HOvTudUeyK2WXAaIfmDgsyslYrRBeFIlsi54AYsFGUuhmvrQ==",
      "license": "MIT",
      "dependencies": {
        "es-errors": "^1.3.0",
        "object-inspect": "^1.13.4",
        "side-channel-list": "^1.0.1",
        "side-channel-map": "^1.0.1",
        "side-channel-weakmap": "^1.0.2"
      },
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/side-channel-list": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/side-channel-list/-/side-channel-list-1.0.1.tgz",
      "integrity": "sha512-mjn/0bi/oUURjc5Xl7IaWi/OJJJumuoJFQJfDDyO46+hBWsfaVM65TBHq2eoZBhzl9EchxOijpkbRC8SVBQU0w==",
      "license": "MIT",
      "dependencies": {
        "es-errors": "^1.3.0",
        "object-inspect": "^1.13.4"
      },
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/side-channel-map": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/side-channel-map/-/side-channel-map-1.0.1.tgz",
      "integrity": "sha512-VCjCNfgMsby3tTdo02nbjtM/ewra6jPHmpThenkTYh8pG9ucZ/1P8So4u4FGBek/BjpOVsDCMoLA/iuBKIFXRA==",
      "license": "MIT",
      "dependencies": {
        "call-bound": "^1.0.2",
        "es-errors": "^1.3.0",
        "get-intrinsic": "^1.2.5",
        "object-inspect": "^1.13.3"
      },
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/side-channel-weakmap": {
      "version": "1.0.2",
      "resolved": "https://registry.npmjs.org/side-channel-weakmap/-/side-channel-weakmap-1.0.2.tgz",
      "integrity": "sha512-WPS/HvHQTYnHisLo9McqBHOJk2FkHO/tlpvldyrnem4aeQp4hai3gythswg6p01oSoTl58rcpiFAjF2br2Ak2A==",
      "license": "MIT",
      "dependencies": {
        "call-bound": "^1.0.2",
        "es-errors": "^1.3.0",
        "get-intrinsic": "^1.2.5",
        "object-inspect": "^1.13.3",
        "side-channel-map": "^1.0.1"
      },
      "engines": {
        "node": ">= 0.4"
      },
      "funding": {
        "url": "https://github.com/sponsors/ljharb"
      }
    },
    "node_modules/sparse-bitfield": {
      "version": "3.0.3",
      "resolved": "https://registry.npmjs.org/sparse-bitfield/-/sparse-bitfield-3.0.3.tgz",
      "integrity": "sha512-kvzhi7vqKTfkh0PZU+2D2PIllw2ymqJKujUcyPMd9Y75Nv4nPbGJZXNhxsgdQab2BmlDct1YnfQCguEvHr7VsQ==",
      "license": "MIT",
      "dependencies": {
        "memory-pager": "^1.0.2"
      }
    },
    "node_modules/statuses": {
      "version": "2.0.2",
      "resolved": "https://registry.npmjs.org/statuses/-/statuses-2.0.2.tgz",
      "integrity": "sha512-DvEy55V3DB7uknRo+4iOGT5fP1slR8wQohVdknigZPMpMstaKJQWhwiYBACJE3Ul2pTnATihhBYnRhZQHGBiRw==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/toidentifier": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/toidentifier/-/toidentifier-1.0.1.tgz",
      "integrity": "sha512-o5sSPKEkg/DIQNmH43V0/uerLrpzVedkUh8tGNvaeXpfpuwjKenlSox/2O/BTlZUtEe+JG7s5YhEz608PlAHRA==",
      "license": "MIT",
      "engines": {
        "node": ">=0.6"
      }
    },
    "node_modules/tr46": {
      "version": "5.1.1",
      "resolved": "https://registry.npmjs.org/tr46/-/tr46-5.1.1.tgz",
      "integrity": "sha512-hdF5ZgjTqgAntKkklYw0R03MG2x/bSzTtkxmIRw/sTNV8YXsCJ1tfLAX23lhxhHJlEf3CRCOCGGWw3vI3GaSPw==",
      "license": "MIT",
      "dependencies": {
        "punycode": "^2.3.1"
      },
      "engines": {
        "node": ">=18"
      }
    },
    "node_modules/type-is": {
      "version": "1.6.18",
      "resolved": "https://registry.npmjs.org/type-is/-/type-is-1.6.18.tgz",
      "integrity": "sha512-TkRKr9sUTxEH8MdfuCSP7VizJyzRNMjj2J2do2Jr3Kym598JVdEksuzPQCnlFPW4ky9Q+iA+ma9BGm06XQBy8g==",
      "license": "MIT",
      "dependencies": {
        "media-typer": "0.3.0",
        "mime-types": "~2.1.24"
      },
      "engines": {
        "node": ">= 0.6"
      }
    },
    "node_modules/unpipe": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/unpipe/-/unpipe-1.0.0.tgz",
      "integrity": "sha512-pjy2bYhSsufwWlKwPc+l3cN7+wuJlK6uz0YdJEOlQDbl6jo/YlPi4mb8agUkVC8BF7V8NuzeyPNqRksA3hztKQ==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/utils-merge": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/utils-merge/-/utils-merge-1.0.1.tgz",
      "integrity": "sha512-pMZTvIkT1d+TFGvDOqodOclx0QWkkgi6Tdoa8gC8ffGAAqz9pzPTZWAybbsHHoED/ztMtkv/VoYTYyShUn81hA==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.4.0"
      }
    },
    "node_modules/vary": {
      "version": "1.1.2",
      "resolved": "https://registry.npmjs.org/vary/-/vary-1.1.2.tgz",
      "integrity": "sha512-BNGbWLfd0eUPabhkXUVm0j8uuvREyTh5ovRa/dyow/BqAbZJyC+5fU+IzQOzmAKzYqYRAISoRhdQr3eIZ/PXqg==",
      "license": "MIT",
      "engines": {
        "node": ">= 0.8"
      }
    },
    "node_modules/webidl-conversions": {
      "version": "7.0.0",
      "resolved": "https://registry.npmjs.org/webidl-conversions/-/webidl-conversions-7.0.0.tgz",
      "integrity": "sha512-VwddBukDzu71offAQR975unBIGqfKZpM+8ZX6ySk8nYhVoo5CYaZyzt3YBvYtRtO+aoGlqxPg/B87NGVZ/fu6g==",
      "license": "BSD-2-Clause",
      "engines": {
        "node": ">=12"
      }
    },
    "node_modules/whatwg-url": {
      "version": "14.2.0",
      "resolved": "https://registry.npmjs.org/whatwg-url/-/whatwg-url-14.2.0.tgz",
      "integrity": "sha512-De72GdQZzNTUBBChsXueQUnPKDkg/5A5zp7pFDuQAj5UFoENpiACU0wlCvzpAGnTkj++ihpKwKyYewn/XNUbKw==",
      "license": "MIT",
      "dependencies": {
        "tr46": "^5.1.0",
        "webidl-conversions": "^7.0.0"
      },
      "engines": {
        "node": ">=18"
      }
    }
  }
}

```

## NodeSentinel/demo-app/vulnerable/package.json

```json
{
  "name": "nodesentinel-demo-vulnerable",
  "version": "1.0.0",
  "description": "Intentionally vulnerable Express + MongoDB test target for NodeSentinel (local lab use only)",
  "private": true,
  "main": "server.js",
  "scripts": {
    "start": "node server.js"
  },
  "dependencies": {
    "cookie-parser": "^1.4.7",
    "dotenv": "^16.4.7",
    "express": "^4.21.2",
    "jsonwebtoken": "^9.0.2",
    "mongodb": "^6.12.0"
  }
}

```

## NodeSentinel/demo-app/vulnerable/routes/auth.js

```javascript
const express = require('express');
const { getDB } = require('../db');
const { signToken, authenticate } = require('../middleware/auth');

const router = express.Router();

// VULNERABILITY: Brute-Force Exposure (no rate limiting or account lockout on login)
async function handleLogin(req, res) {
  try {
    const { username, password } = req.body || {};

    if (username === undefined || password === undefined) {
      return res.status(400).json({ error: 'username and password are required' });
    }

    const db = getDB();

    // VULNERABILITY: NoSQL Injection (passes raw req.body fields directly into MongoDB query)
    const user = await db.collection('users').findOne({ username, password });

    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = signToken(user);

    // VULNERABILITY: Insecure Cookie Configuration (missing HttpOnly, Secure, and SameSite flags)
    res.cookie('session_id', token);

    return res.status(200).json({
      message: 'Login successful',
      token,
      user: {
        id: String(user._id),
        username: user.username,
        role: user.role,
        email: user.email,
      },
    });
  } catch (err) {
    return res.status(500).json({ error: 'Login failed', details: err.message });
  }
}

router.post('/login', handleLogin);

router.get('/profile', authenticate, async (req, res) => {
  try {
    const db = getDB();
    const user = await db.collection('users').findOne(
      { username: req.user.username },
      { projection: { password: 0 } }
    );

    if (!user) {
      return res.status(200).json({
        user: {
          id: req.user.sub || null,
          username: req.user.username || null,
          role: req.user.role || null,
        },
      });
    }

    return res.status(200).json({
      user: {
        id: String(user._id),
        username: user.username,
        role: user.role,
        email: user.email,
      },
    });
  } catch (err) {
    return res.status(500).json({ error: 'Failed to load profile', details: err.message });
  }
});

module.exports = { router, handleLogin };

```

## NodeSentinel/demo-app/vulnerable/routes/products.js

```javascript
const express = require('express');
const { getDB } = require('../db');

const router = express.Router();

// VULNERABILITY: NoSQL $where Injection (interpolates unsanitized user input into a MongoDB $where clause)
router.get('/products/search', async (req, res) => {
  try {
    const db = getDB();
    const { q } = req.query;

    let filter = {};
    if (q !== undefined && q !== '') {
      if (typeof q === 'string') {
        const lower = q.toLowerCase();
        filter = {
          $where: `this.name.toLowerCase().indexOf('${lower}') !== -1 || this.category.toLowerCase().indexOf('${lower}') !== -1`,
        };
      } else {
        filter = { name: q };
      }
    }

    const products = await db.collection('products').find(filter).toArray();

    return res.status(200).json({
      count: products.length,
      products: products.map((p) => ({
        id: String(p._id),
        sku: p.sku,
        name: p.name,
        category: p.category,
        price: p.price,
        inStock: p.inStock,
      })),
    });
  } catch (err) {
    return res.status(500).json({ error: 'Product search failed', details: err.message });
  }
});

module.exports = router;

```

## NodeSentinel/demo-app/vulnerable/routes/users.js

```javascript
const express = require('express');
const { getDB } = require('../db');

const router = express.Router();

// VULNERABILITY: NoSQL Injection in Query Endpoint (unsanitized req.query passed into MongoDB filter)
async function handleUserSearch(req, res) {
  try {
    const db = getDB();
    const name = req.query.name !== undefined ? req.query.name : req.query.username;

    const filter = name !== undefined && name !== '' ? { username: name } : {};
    const users = await db
      .collection('users')
      .find(filter, { projection: { password: 0 } })
      .toArray();

    return res.status(200).json({
      count: users.length,
      users: users.map((u) => ({
        id: String(u._id),
        username: u.username,
        role: u.role,
        email: u.email,
      })),
    });
  } catch (err) {
    return res.status(500).json({ error: 'User search failed', details: err.message });
  }
}

router.get('/users/search', handleUserSearch);
router.get('/users', handleUserSearch);

module.exports = router;

```

## NodeSentinel/demo-app/vulnerable/server.js

```javascript
const path = require('path');
const dotenv = require('dotenv');

dotenv.config({ path: path.join(__dirname, '.env') });
dotenv.config({ path: path.join(__dirname, '..', '.env') });

const express = require('express');
const cookieParser = require('cookie-parser');
const { connectDB, getDB } = require('./db');
const { router: authRouter, handleLogin } = require('./routes/auth');
const usersRouter = require('./routes/users');
const productsRouter = require('./routes/products');

const app = express();

// Express extended query parser allows nested query objects (e.g. bracket notation)
app.set('query parser', 'extended');

// VULNERABILITY: Missing Security Headers (Helmet is intentionally omitted: no CSP, HSTS, or X-Frame-Options)

// VULNERABILITY: Permissive Wildcard CORS with Credentials
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
  if (req.method === 'OPTIONS') {
    return res.sendStatus(204);
  }
  return next();
});

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

app.get('/', (req, res) => {
  // VULNERABILITY: Insecure Cookie Configuration (missing HttpOnly, Secure, and SameSite flags)
  res.cookie('session_id', 'demo-guest-session');

  res.status(200).json({
    app: 'NodeSentinel Demo App (Vulnerable)',
    warning: 'FOR LOCAL EDUCATIONAL TESTING ONLY - NEVER DEPLOY PUBLICLY',
    endpoints: [
      'GET /api/health',
      'POST /api/login',
      'GET /api/profile',
      'GET /api/users/search?name=...',
      'GET /api/products/search?q=...',
    ],
  });
});

app.get('/api/health', (req, res) => {
  let dbName = null;
  try {
    dbName = getDB().databaseName;
  } catch (_) {
    dbName = 'disconnected';
  }
  res.status(200).json({
    status: 'ok',
    variant: 'vulnerable',
    database: dbName,
  });
});

// Mount API routes and /login compatibility alias
app.use('/api', authRouter);
app.use('/api', usersRouter);
app.use('/api', productsRouter);
app.post('/login', handleLogin);

const HOST = process.env.HOST || process.env.VULN_HOST || '127.0.0.1';
const PORT = Number(process.env.PORT || process.env.VULN_PORT || 3001);

async function start() {
  try {
    await connectDB();
    const server = app.listen(PORT, HOST, () => {
      console.log(`[vulnerable] Server listening on http://${HOST}:${PORT}`);
      console.log('[vulnerable] WARNING: Deliberately vulnerable test target. Local lab use only.');
    });
    return server;
  } catch (err) {
    console.error('[vulnerable] Startup failed:', err.message);
    process.exit(1);
  }
}

if (require.main === module) {
  start();
}

module.exports = { app, start };

```

## NodeSentinel/engine.py

```python
"""Scanner core: Finding model, HTTP client, module interface and engine."""
from __future__ import annotations

import importlib
import json
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional
from urllib.parse import urljoin

import requests

from config import ScanConfig

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    module: str
    title: str
    severity: str          # info | low | medium | high | critical
    endpoint: str
    evidence: str
    remediation: str = ""
    finding_id: str = ""
    description: str = ""
    category: str = ""


class HttpClient:
    """Thin requests wrapper: shared session, timeouts, never raises."""

    def __init__(self, cfg: ScanConfig):
        self.cfg = cfg
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "NodeSentinel/0.1", **cfg.headers})
        self.errors: List[str] = []

    def url(self, path: str) -> str:
        if path.startswith(("http://", "https://")):
            return path
        return urljoin(self.cfg.target + "/", path.lstrip("/"))

    def request(self, method: str, path: str, stateless: bool = False,
                **kwargs) -> Optional[requests.Response]:
        url = self.url(path)
        sess = self.session
        if stateless:  # no stored cookies, so "anonymous" really is anonymous
            sess = requests.Session()
            sess.headers.update(self.session.headers)
        try:
            return sess.request(
                method.upper(), url,
                timeout=self.cfg.timeout,
                verify=self.cfg.verify_tls,
                allow_redirects=False,
                **kwargs,
            )
        except requests.exceptions.SSLError as e:
            self.errors.append(f"TLS error for {url}: {e}")
        except requests.exceptions.Timeout:
            self.errors.append(f"Timeout after {self.cfg.timeout}s for {url}")
        except requests.exceptions.ConnectionError as e:
            self.errors.append(f"Connection failed for {url}: {e}")
        except requests.exceptions.RequestException as e:
            self.errors.append(f"Request error for {url}: {e}")
        return None


class ScannerModule(ABC):
    """Common interface every detection module implements."""

    name: str = "base"
    description: str = ""

    def __init__(self, cfg: ScanConfig, client: HttpClient):
        self.cfg = cfg
        self.client = client

    @abstractmethod
    def run(self) -> List[Finding]:
        """Run the checks and return any findings."""


# name -> "module_path:ClassName" (lazy so one broken module can't break the CLI)
MODULE_REGISTRY: Dict[str, str] = {
    "nosql": "nosql:NoSQLInjectionModule",
    "jwt": "jwt_check:JWTCheckModule",
    "headers": "nodesentinel.modules.adapters:HeadersModule",
    "bruteforce": "nodesentinel.modules.adapters:BruteForceModule",
}


class ScanEngine:
    def __init__(self, cfg: ScanConfig):
        self.cfg = cfg
        self.client = HttpClient(cfg)
        self.findings: List[Finding] = []
        self.module_errors: List[str] = []

    MODULE_ORDER = ["jwt", "nosql", "headers", "bruteforce"]  # bruteforce last

    @staticmethod
    def available_modules() -> List[str]:
        order = ScanEngine.MODULE_ORDER
        return [m for m in order if m in MODULE_REGISTRY] + \
               sorted(m for m in MODULE_REGISTRY if m not in order)

    def _load(self, name: str) -> ScannerModule:
        mod_path, cls_name = MODULE_REGISTRY[name].split(":")
        cls = getattr(importlib.import_module(mod_path), cls_name)
        return cls(self.cfg, self.client)

    def run(self, selected: Optional[List[str]] = None) -> List[Finding]:
        for name in selected or self.available_modules():
            if name not in MODULE_REGISTRY:
                self.module_errors.append(f"Unknown module: {name}")
                continue
            try:
                self.findings.extend(self._load(name).run())
            except ModuleNotFoundError as e:
                self.module_errors.append(f"Module '{name}' skipped (not installed yet): {e.name}")
            except Exception as e:  # keep scanning even if one module fails
                self.module_errors.append(f"Module '{name}' crashed: {type(e).__name__}: {e}")
        self.findings.sort(key=lambda f: -SEVERITY_ORDER.get(f.severity, 0))
        return self.findings

    def to_json(self) -> str:
        return json.dumps(
            {
                "target": self.cfg.target,
                "findings": [asdict(f) for f in self.findings],
                "errors": self.client.errors + self.module_errors,
            },
            indent=2,
        )

    def to_text(self) -> str:
        lines = [f"NodeSentinel report for {self.cfg.target}", "=" * 60]
        if not self.findings:
            lines.append("No findings.")
        for f in self.findings:
            lines += [
                f"[{f.severity.upper()}] {f.title}  ({f.module})",
                f"  Endpoint : {f.endpoint}",
                f"  Evidence : {f.evidence}",
            ]
            if f.remediation:
                lines.append(f"  Fix      : {f.remediation}")
            lines.append("")
        errs = self.client.errors + self.module_errors
        if errs:
            lines.append("Errors:")
            lines += [f"  - {e}" for e in errs]
        return "\n".join(lines)

```

## NodeSentinel/HANDOFF.md

````markdown
# NodeSentinel Demo-App Handoff Guide

This guide is for the NodeSentinel scanner authors (NoSQLi, JWT, Security Headers/CORS/Cookies, and Brute-Force modules) integrating against the `demo-app/` test targets.

> **Local Lab Only:** Both servers bind strictly to `127.0.0.1`. Never expose the vulnerable app publicly.

---

## 1. Base URLs & Ports

| Variant | Base URL | Port | MongoDB Database | Start Command (from `demo-app/`) |
| --- | --- | --- | --- | --- |
| **Vulnerable** | `http://127.0.0.1:3001` | `3001` | `demo_vulnerable` | `npm run start:vulnerable` |
| **Secure (Hardened)** | `http://127.0.0.1:3002` | `3002` | `demo_secure` | `npm run start:secure` |

---

## 2. Quick Setup & Resetting Databases

```bash
cd demo-app
docker compose up -d          # Starts MongoDB 7 on 127.0.0.1:27017
npm run install:all           # Installs root, vulnerable, and secure dependencies
npm run seed                  # Resets & seeds both demo_vulnerable and demo_secure
```

**Resetting after brute-force / lockout tests:**
Running brute-force tests against `http://127.0.0.1:3002` triggers both IP rate limiting (15 min window, restarts when the secure server restarts) and per-account lockout in MongoDB (`lockUntil`). To reset database state cleanly between scanner runs:

```bash
npm run seed
```

---

## 3. Test Credentials

Seeded into both `demo_vulnerable` (plaintext) and `demo_secure` (`bcryptjs` hashed):

| Username | Password | Role | Email |
| --- | --- | --- | --- |
| `admin` | `Admin@123` | `admin` | `admin@nodesentinel.local` |
| `alice` | `Alice@123` | `user` | `alice@nodesentinel.local` |
| `bob` | `Bob@123` | `user` | `bob@nodesentinel.local` |

Both databases also contain **10 seeded products** (`NS-001` through `NS-010`).

---

## 4. Endpoints & Example Requests

Both `:3001` and `:3002` expose the exact same routes:

### `GET /`
Returns app status JSON and sets a `session_id` cookie (useful for header/CORS/cookie scanners targeting the root URL).

```http
GET / HTTP/1.1
Host: 127.0.0.1:3001
Origin: https://nodesentinel-test.invalid
```

### `GET /api/health`
Returns server status and connected MongoDB database name.

```http
GET /api/health HTTP/1.1
Host: 127.0.0.1:3001
```

### `POST /api/login` (alias: `POST /login`)
Authenticates a user, sets the `session_id` cookie, and returns a JWT in the `token` field.

```http
POST /api/login HTTP/1.1
Host: 127.0.0.1:3001
Content-Type: application/json

{"username": "admin", "password": "Admin@123"}
```

Response (`200 OK`):
```json
{
  "message": "Login successful",
  "token": "<jwt>",
  "user": { "id": "...", "username": "admin", "role": "admin", "email": "admin@nodesentinel.local" }
}
```

### `GET /api/profile`
Protected endpoint requiring `Authorization: Bearer <token>` (or `session_id` cookie).

```http
GET /api/profile HTTP/1.1
Host: 127.0.0.1:3001
Authorization: Bearer <token>
```

### `GET /api/users/search?name=...` (alias: `GET /api/users`)
Queries users by username.

```http
GET /api/users/search?name=alice HTTP/1.1
Host: 127.0.0.1:3001
```

### `GET /api/products/search?q=...`
Searches products by name or category.

```http
GET /api/products/search?q=keyboard HTTP/1.1
Host: 127.0.0.1:3001
```

---

## 5. Seeded Vulnerabilities & Expected Scanner Findings

| Scanner Module | Target Endpoint(s) | Vulnerability in `:3001` (Vulnerable) | Expected Finding on `:3001` | Expected Result on `:3002` (Secure) |
| --- | --- | --- | --- | --- |
| **NoSQL Injection** (`nosql`) | `POST /api/login`, `GET /api/users/search`, `GET /api/products/search` | Raw `req.body` passed to `users.findOne({ username, password })`; raw `req.query.name` passed to `users.find()`; `req.query.q` interpolated into MongoDB `$where`. | **High** finding: operator injection (`$ne`, `$gt`) bypasses login (`200` vs baseline `401`) and expands query results. | **No findings** (returns `400` on operator objects via Joi + `express-mongo-sanitize`, `0` matches on literal `$where` string). |
| **JWT Weaknesses** (`jwt`) | `POST /api/login`, `GET /api/profile` | Signed with weak secret `secret123` *(included in the scanner's default wordlist)*; no `exp` claim; `/api/profile` accepts unsigned `alg: "none"` tokens. | **Critical**: weak HMAC secret (`secret123`); **Critical**: `alg: none` accepted on `/api/profile`; **Medium**: missing `exp` claim. | **No findings** (strong 32+ char secret, `15m` expiry, pinned `HS256`, rejects `alg: none` with `401`). |
| **Headers, CORS & Cookies** (`headers`) | `GET /`, `POST /api/login` | No Helmet (`Content-Security-Policy`, `X-Frame-Options`, `Strict-Transport-Security` absent); returns `Access-Control-Allow-Origin: *` + `Access-Control-Allow-Credentials: true`; `Set-Cookie: session_id=...` lacks `HttpOnly`, `Secure`, `SameSite`. | **Medium**: `HDR-001` (missing CSP), `HDR-002` (missing X-Frame-Options/frame-ancestors), `CORS-001` (wildcard origin + credentials), `COOKIE-001-HTTPONLY`, `COOKIE-001-SECURE`; **Low**: `COOKIE-001-SAMESITE`. | **No findings** (`helmet` CSP + `frame-ancestors 'none'` + `X-Frame-Options: DENY` + HSTS; untrusted `Origin` not reflected; cookie has `HttpOnly; Secure; SameSite=Strict`). |
| **Brute-Force Exposure** (`bruteforce`) | `POST /api/login` and `POST /login` | Unlimited failed login attempts accepted (`401` every time, no `429`/`423`, no `Retry-After`, no `X-RateLimit-Remaining`). | **Medium**: `BRUTE-002` (No login rate limiting observed). | **Informational**: `BRUTE-001` (Rate-limit observed via `X-RateLimit-Remaining: 0`, HTTP `429` + `Retry-After`, and/or HTTP `423` account lockout). |
````

## NodeSentinel/jwt_check.py

```python
"""JWT security checks: alg:none, missing/long expiry, weak HMAC secrets."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Dict, List, Optional, Tuple

from engine import Finding, ScannerModule

HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def parse_jwt(token: str) -> Optional[Tuple[Dict, Dict, str]]:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(b64url_decode(parts[0]))
        payload = json.loads(b64url_decode(parts[1]))
        if not isinstance(header, dict) or not isinstance(payload, dict):
            return None
        return header, payload, parts[2]
    except (ValueError, UnicodeDecodeError):
        return None


class JWTCheckModule(ScannerModule):
    name = "jwt"
    description = "Checks alg:none acceptance, token expiry and weak HMAC secrets."

    def run(self) -> List[Finding]:
        token = self.cfg.token or self._login()
        if not token:
            return [Finding(self.name, "No JWT available to test", "info", self.cfg.target,
                            "Provide --token, or --login-path with --login-creds.")]
        parsed = parse_jwt(token)
        if not parsed:
            return [Finding(self.name, "Supplied token is not a valid JWT", "info",
                            self.cfg.target, "Expected three base64url segments.")]
        header, payload, _ = parsed
        findings = self._check_expiry(payload)
        findings += self._check_weak_secret(token, header)
        findings += self._check_alg_none(token, payload)
        return findings

    # -- token acquisition ------------------------------------------------
    def _login(self) -> Optional[str]:
        if not self.cfg.login_path:
            return None
        resp = self.client.request("POST", self.cfg.login_path, json=self.cfg.login_creds)
        if resp is None:
            return None
        try:
            body = resp.json()
        except ValueError:
            return None
        return self._find_key(body, self.cfg.token_field)

    @staticmethod
    def _find_key(obj, key: str) -> Optional[str]:
        if isinstance(obj, dict):
            if isinstance(obj.get(key), str):
                return obj[key]
            for v in obj.values():
                found = JWTCheckModule._find_key(v, key)
                if found:
                    return found
        return None

    # -- checks -----------------------------------------------------------
    def _check_expiry(self, payload: Dict) -> List[Finding]:
        exp = payload.get("exp")
        where = "token claims"
        if exp is None:
            return [Finding(self.name, "JWT has no expiry (exp) claim", "medium", where,
                            "Token never expires if stolen.",
                            "Set a short 'exp' (e.g. 15 min) and use refresh tokens.")]
        if not isinstance(exp, (int, float)):
            return [Finding(self.name, "JWT 'exp' claim is not numeric", "low", where, f"exp={exp!r}")]
        start = payload.get("iat") if isinstance(payload.get("iat"), (int, float)) else time.time()
        lifetime = exp - start
        if lifetime > self.cfg.max_lifetime_seconds:
            return [Finding(self.name, "JWT lifetime is excessive", "low", where,
                            f"Lifetime ~{lifetime/3600:.1f}h exceeds limit of "
                            f"{self.cfg.max_lifetime_seconds/3600:.1f}h.",
                            "Shorten access-token lifetime and rotate with refresh tokens.")]
        return []

    def _check_weak_secret(self, token: str, header: Dict) -> List[Finding]:
        alg = header.get("alg")
        digest = HMAC_ALGS.get(alg)
        if not digest:
            return []
        signing_input, sig = token.rsplit(".", 1)
        try:
            expected = b64url_decode(sig)
        except ValueError:
            return []
        for cand in self.cfg.secret_candidates():
            mac = hmac.new(cand.encode(), signing_input.encode(), digest).digest()
            if hmac.compare_digest(mac, expected):
                return [Finding(self.name, "JWT signed with a weak/guessable HMAC secret",
                                "critical", "token signature",
                                "Secret matched a wordlist entry (the signing secret is guessable).",
                                "Use a random secret of 32+ bytes from a secrets manager "
                                "and rotate it; existing tokens are forgeable.")]
        return []

    def _auth_headers(self, token: str) -> Dict[str, str]:
        return {self.cfg.auth_header: f"{self.cfg.auth_scheme} {token}".strip()}

    def _check_alg_none(self, token: str, payload: Dict) -> List[Finding]:
        path = self.cfg.protected_path
        if not path:
            return [Finding(self.name, "alg:none test skipped", "info", self.cfg.target,
                            "Provide --protected-path (an endpoint requiring auth) to enable it.")]
        valid = self.client.request("GET", path, stateless=True, headers=self._auth_headers(token))
        anon = self.client.request("GET", path, stateless=True)
        if valid is None or anon is None:
            return []
        if valid.status_code >= 400:
            return [Finding(self.name, "alg:none test skipped", "info", path,
                            f"Valid token was rejected ({valid.status_code}); cannot compare.")]
        if anon.status_code < 400:
            return [Finding(self.name, "alg:none test inconclusive", "info", path,
                            "Endpoint is accessible without a token; choose a protected path.")]
        for alg in ("none", "None", "NONE", "nOnE"):
            forged = f"{b64url_encode(json.dumps({'alg': alg, 'typ': 'JWT'}).encode())}." \
                     f"{b64url_encode(json.dumps(payload).encode())}."
            resp = self.client.request("GET", path, stateless=True, headers=self._auth_headers(forged))
            if resp is not None and 200 <= resp.status_code < 300:
                return [Finding(self.name, "Server accepts unsigned JWT (alg: none)", "critical",
                                path, f"alg='{alg}' token returned {resp.status_code} "
                                      f"while anonymous returned {anon.status_code}.",
                                "Pin the allowed algorithms in your verify() call "
                                "(e.g. jsonwebtoken: {algorithms: ['HS256']}).")]
        return []

```

## NodeSentinel/main.py

```python
#!/usr/bin/env python3
"""NodeSentinel - security scanner for Node.js/Express APIs (NoSQLi + JWT)."""
from __future__ import annotations

import argparse
import json
import sys

from config import Endpoint, ScanConfig
from engine import ScanEngine


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nodesentinel",
        description="Scan a Node.js API you own or are authorized to test.")
    p.add_argument("url", nargs="?", help="Target base URL, e.g. http://localhost:3000")
    p.add_argument("-c", "--config", help="JSON config file (CLI flags override it)")
    p.add_argument("-e", "--endpoint", action="append", default=[],
                   help="Endpoint to test for NoSQLi, 'METHOD:/path' (repeatable)")
    p.add_argument("-m", "--modules", help=f"Comma-separated modules (default: all: "
                                           f"{','.join(ScanEngine.available_modules())})")
    p.add_argument("--token", help="JWT to analyse")
    p.add_argument("--login-path", help="Login endpoint used to obtain a JWT")
    p.add_argument("--login-creds", help='JSON creds, e.g. \'{"username":"a","password":"b"}\'')
    p.add_argument("--token-field", help="JSON key of token in login response (default: token)")
    p.add_argument("--protected-path", help="Auth-protected endpoint for the alg:none test")
    p.add_argument("--wordlist", help="Extra weak-secret wordlist file")
    p.add_argument("--timeout", type=float, help="Request timeout in seconds")
    p.add_argument("--insecure", action="store_true", help="Skip TLS verification")
    p.add_argument("-o", "--output", choices=["text", "json", "html"], default="text")  
    return p


def make_config(args: argparse.Namespace) -> ScanConfig:
    if args.config:
        cfg = ScanConfig.from_file(args.config)
        if args.url:
            cfg.target = ScanConfig(target=args.url).target
    elif args.url:
        cfg = ScanConfig(target=args.url)
    else:
        raise ValueError("Provide a target URL or --config")
    if args.endpoint:
        cfg.endpoints = [Endpoint.parse(e) for e in args.endpoint]
    for attr, val in {
        "token": args.token, "login_path": args.login_path,
        "token_field": args.token_field, "protected_path": args.protected_path,
        "wordlist_path": args.wordlist, "timeout": args.timeout,
    }.items():
        if val is not None:
            setattr(cfg, attr, val)
    if args.login_creds:
        cfg.login_creds = json.loads(args.login_creds)
    if args.insecure:
        cfg.verify_tls = False
    return cfg

def findings_as_dicts(engine):
    out = []
    for i, f in enumerate(engine.findings, 1):
        out.append({
            "id": f.finding_id or f"{f.module.upper()}-{i:03d}",
            "title": f.title,
            "severity": "Informational" if f.severity == "info" else f.severity.capitalize(),
            "category": f.category or f.module,
            "description": f.description or f.evidence,
            "evidence": f.evidence,
            "endpoint": f.endpoint,
            "recommendation": f.remediation,
        })
    return out

def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = make_config(args)
    except (ValueError, OSError, TypeError, json.JSONDecodeError) as e:
        print(f"Config error: {e}", file=sys.stderr)
        return 2
    engine = ScanEngine(cfg)
    engine.run(args.modules.split(",") if args.modules else None)
  
    if args.output == "html":
        from nodesentinel.reporter.html_report import generate_html_report
        print(generate_html_report(cfg.target, findings_as_dicts(engine)))
    else:
        print(engine.to_json() if args.output == "json" else engine.to_text())
    return 2 if engine.module_errors else (1 if any(f.severity != "info" for f in engine.findings) else 0)


if __name__ == "__main__":
    sys.exit(main())

```

## NodeSentinel/nodesentinel/modules/adapters.py

```python
from __future__ import annotations
import os
from typing import List
from engine import Finding, ScannerModule
from nodesentinel.modules import brute_force, headers

_SEVERITY = {"critical": "critical", "high": "high", "medium": "medium",
             "low": "low", "informational": "info", "info": "info"}


def _convert(module, raw, endpoint):
    return Finding(
        module=module, title=raw.get("title", ""),
        severity=_SEVERITY.get(str(raw.get("severity", "info")).lower(), "info"),
        endpoint=endpoint, evidence=raw.get("evidence", ""),
        remediation=raw.get("recommendation", ""),
        finding_id=raw.get("id", ""), description=raw.get("description", ""),
        category=raw.get("category", ""))


class HeadersModule(ScannerModule):
    name = "headers"
    description = "Checks security headers, CORS policy and cookie attributes."

    def run(self) -> List[Finding]:
        raw = headers.run(self.cfg.target, self.client.session)
        return [_convert(self.name, r, self.cfg.target) for r in raw]


class BruteForceModule(ScannerModule):
    name = "bruteforce"
    description = "Bounded bad-login probe for rate limiting / lockout."

    def run(self) -> List[Finding]:
        path = self.cfg.login_path or "/login"
        prev = os.environ.get("NODESENTINEL_LOGIN_PATH")
        os.environ["NODESENTINEL_LOGIN_PATH"] = path
        try:
            raw = brute_force.run(self.cfg.target, self.client.session)
        finally:
            if prev is None:
                os.environ.pop("NODESENTINEL_LOGIN_PATH", None)
            else:
                os.environ["NODESENTINEL_LOGIN_PATH"] = prev
        return [_convert(self.name, r, self.cfg.target + path) for r in raw]
```

## NodeSentinel/nodesentinel/modules/brute_force.py

```python
import os
from urllib.parse import urljoin


def _finding(
    finding_id,
    title,
    severity,
    description,
    evidence,
    recommendation,
):
    return {
        "id": finding_id,
        "title": title,
        "severity": severity,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation,
        "category": "Brute Force Protection",
    }


def run(target, session):
    """
    Perform a small, bounded login rate-limit check.

    Only use this against an application you own or have permission
    to test. The default endpoint is /login. You can override it by
    setting NODESENTINEL_LOGIN_PATH.

    Returns:
        A list of finding dictionaries.
    """
    findings = []

    login_path = os.getenv("NODESENTINEL_LOGIN_PATH", "/login")

    if not login_path.startswith("/"):
        login_path = "/" + login_path

    login_url = urljoin(target.rstrip("/") + "/", login_path.lstrip("/"))

    max_attempts = 5
    rate_limit_observed = False
    responses_received = 0

    for attempt in range(1, max_attempts + 1):
        try:
            response = session.post(
                login_url,
                json={
                    "username": "nodesentinel_test_user",
                    "email": "nodesentinel_test_user@example.invalid",
                    "password": "NodeSentinel_Invalid_Test_Password",
                },
                timeout=10,
                allow_redirects=False,
            )

            responses_received += 1

            status_code = response.status_code
            headers = response.headers

            retry_after = headers.get("Retry-After")
            remaining = headers.get("X-RateLimit-Remaining")

            if status_code in (423, 429):
                rate_limit_observed = True
                break

            if retry_after:
                rate_limit_observed = True
                break

            if remaining is not None:
                try:
                    if int(remaining) <= 0:
                        rate_limit_observed = True
                        break
                except ValueError:
                    pass

        except Exception as error:
            findings.append(
                _finding(
                    "BRUTE-ERROR",
                    "Login rate-limit check could not be completed",
                    "Informational",
                    "NodeSentinel could not complete the login endpoint test.",
                    str(error),
                    "Verify the login endpoint and ensure the authorized "
                    "test application is running.",
                )
            )
            return findings

    if rate_limit_observed:
        findings.append(
            _finding(
                "BRUTE-001",
                "Login rate limiting or lockout behavior observed",
                "Informational",
                "The login endpoint returned a response or header indicating "
                "that rate limiting or account lockout may be active.",
                (
                    f"Rate-limit behavior observed after "
                    f"{responses_received} request(s)."
                ),
                "Verify that the protection is consistently enforced, "
                "applies to relevant login attempts, and is supported by "
                "appropriate monitoring.",
            )
        )

    else:
        findings.append(
            _finding(
                "BRUTE-002",
                "No login rate limiting observed",
                "Medium",
                f"The login endpoint accepted {responses_received} test "
                "request(s) without an identifiable rate-limit or lockout "
                "response.",
                (
                    f"{responses_received} bounded test requests were sent. "
                    "No HTTP 429, HTTP 423, Retry-After header, or exhausted "
                    "X-RateLimit-Remaining value was observed."
                ),
                "Implement login rate limiting, progressive delays, and "
                "appropriate account protection. Avoid relying on a single "
                "control.",
            )
        )

    return findings
```

## NodeSentinel/nodesentinel/modules/headers.py

```python
from urllib.parse import urlparse


def _finding(
    finding_id,
    title,
    severity,
    description,
    evidence,
    recommendation,
    category="HTTP Security",
):
    return {
        "id": finding_id,
        "title": title,
        "severity": severity,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation,
        "category": category,
    }


def get_cookie_headers(response):
    """
    Return individual Set-Cookie header values where the HTTP library
    exposes them. Fall back to the combined response header otherwise.
    """
    try:
        raw_headers = response.raw.headers
        cookies = raw_headers.getlist("Set-Cookie")

        if cookies:
            return cookies
    except (AttributeError, TypeError):
        pass

    cookie_header = response.headers.get("Set-Cookie")

    if cookie_header:
        return [cookie_header]

    return []


def check_security_headers(response, findings):
    headers = response.headers
    url_scheme = urlparse(response.url).scheme.lower()

    if not headers.get("Content-Security-Policy"):
        findings.append(
            _finding(
                "HDR-001",
                "Content-Security-Policy header missing",
                "Medium",
                "The response does not include a Content-Security-Policy "
                "header. A suitable CSP can help reduce the impact of "
                "certain content injection attacks.",
                "Content-Security-Policy header was not present.",
                "Define and configure a restrictive Content-Security-Policy "
                "appropriate for the application.",
            )
        )

    csp = headers.get("Content-Security-Policy", "").lower()

    if (
        not headers.get("X-Frame-Options")
        and "frame-ancestors" not in csp
    ):
        findings.append(
            _finding(
                "HDR-002",
                "Clickjacking protection missing",
                "Medium",
                "The response does not include X-Frame-Options or a "
                "Content-Security-Policy frame-ancestors directive.",
                "Neither X-Frame-Options nor CSP frame-ancestors was found.",
                "Configure X-Frame-Options or use the CSP frame-ancestors "
                "directive to control which sites can embed the page.",
            )
        )

    if url_scheme == "https" and not headers.get("Strict-Transport-Security"):
        findings.append(
            _finding(
                "HDR-003",
                "Strict-Transport-Security header missing",
                "Medium",
                "The HTTPS response does not include an HSTS header.",
                "Strict-Transport-Security header was not present.",
                "Configure Strict-Transport-Security with an appropriate "
                "max-age value. Consider includeSubDomains only if all "
                "subdomains support HTTPS.",
            )
        )


def check_cors(response, findings):
    headers = response.headers

    allow_origin = headers.get("Access-Control-Allow-Origin", "")
    allow_credentials = headers.get(
        "Access-Control-Allow-Credentials", ""
    ).lower()

    if not allow_origin:
        return

    if allow_origin == "*" and allow_credentials == "true":
        findings.append(
            _finding(
                "CORS-001",
                "Wildcard CORS origin used with credentials",
                "Medium",
                "The server returns a wildcard Access-Control-Allow-Origin "
                "value together with Access-Control-Allow-Credentials: true. "
                "Browsers reject this combination, but it indicates an "
                "inconsistent CORS configuration.",
                (
                    "Access-Control-Allow-Origin: *; "
                    "Access-Control-Allow-Credentials: true"
                ),
                "Use an explicit allowlist of trusted origins. Do not combine "
                "a wildcard origin with credentialed requests.",
                "CORS",
            )
        )

    elif (
        allow_origin == "https://nodesentinel-test.invalid"
        and allow_credentials == "true"
    ):
        findings.append(
            _finding(
                "CORS-002",
                "CORS reflects an untrusted test origin with credentials",
                "High",
                "The server returned the supplied test origin and enabled "
                "credentialed cross-origin requests. This may indicate "
                "unsafe origin reflection.",
                (
                    "The supplied Origin was reflected in "
                    "Access-Control-Allow-Origin and credentials were enabled."
                ),
                "Validate incoming origins against a strict allowlist. "
                "Never reflect arbitrary Origin values.",
                "CORS",
            )
        )

    elif allow_origin == "https://nodesentinel-test.invalid":
        findings.append(
            _finding(
                "CORS-003",
                "CORS reflects the supplied test origin",
                "Low",
                "The server returned the origin supplied by NodeSentinel. "
                "This may indicate dynamic origin reflection.",
                (
                    "Access-Control-Allow-Origin matched "
                    "https://nodesentinel-test.invalid."
                ),
                "Verify that the application checks origins against a "
                "strict allowlist before returning them.",
                "CORS",
            )
        )


def _parse_cookie_attributes(cookie):
    parts = [part.strip() for part in cookie.split(";")[1:] if part.strip()]
    attributes = {}

    for part in parts:
        if "=" in part:
            attr_name, attr_value = part.split("=", 1)
            attributes[attr_name.strip().lower()] = attr_value.strip().lower()
        else:
            attributes[part.lower()] = True

    return attributes


def check_cookies(response, findings):
    cookies = get_cookie_headers(response)

    for index, cookie in enumerate(cookies, start=1):
        first_part = cookie.split(";", 1)[0]
        cookie_name = (
            first_part.split("=", 1)[0].strip()
            if "=" in first_part
            else "unknown"
        )
        attributes = _parse_cookie_attributes(cookie)

        if "httponly" not in attributes:
            findings.append(
                _finding(
                    f"COOKIE-{index:03d}-HTTPONLY",
                    f"Cookie {cookie_name} missing HttpOnly",
                    "Medium",
                    "The cookie does not include the HttpOnly attribute. "
                    "Client-side scripts may be able to access it.",
                    cookie,
                    "Set the HttpOnly attribute on cookies that do not "
                    "need to be accessed by JavaScript.",
                    "Cookies",
                )
            )

        if "secure" not in attributes:
            findings.append(
                _finding(
                    f"COOKIE-{index:03d}-SECURE",
                    f"Cookie {cookie_name} missing Secure",
                    "Medium",
                    "The cookie does not include the Secure attribute.",
                    cookie,
                    "Set the Secure attribute so the cookie is only sent "
                    "over HTTPS.",
                    "Cookies",
                )
            )

        samesite_value = attributes.get("samesite")

        if samesite_value not in {"strict", "lax", "none"}:
            findings.append(
                _finding(
                    f"COOKIE-{index:03d}-SAMESITE",
                    f"Cookie {cookie_name} missing SameSite",
                    "Low",
                    "The cookie does not explicitly define a SameSite policy.",
                    cookie,
                    "Set an appropriate SameSite value, such as Lax or "
                    "Strict, based on the application's requirements.",
                    "Cookies",
                )
            )

        elif samesite_value == "none" and "secure" not in attributes:
            findings.append(
                _finding(
                    f"COOKIE-{index:03d}-SAMESITE-SECURE",
                    f"Cookie {cookie_name} uses SameSite=None without Secure",
                    "Medium",
                    "A cookie using SameSite=None should also include Secure.",
                    cookie,
                    "Add the Secure attribute when using SameSite=None.",
                    "Cookies",
                )
            )


def run(target, session):
    """
    Run HTTP header, CORS, and cookie checks against the target.

    Args:
        target: Base URL of the authorized target application.
        session: requests.Session-compatible object.

    Returns:
        A list of finding dictionaries.
    """
    findings = []

    try:
        response = session.get(
            target,
            headers={
                "Origin": "https://nodesentinel-test.invalid"
            },
            timeout=10,
            allow_redirects=True,
        )

        check_security_headers(response, findings)
        check_cors(response, findings)
        check_cookies(response, findings)

    except Exception as error:
        findings.append(
            _finding(
                "HDR-ERROR",
                "HTTP security checks could not be completed",
                "Informational",
                "NodeSentinel could not retrieve the target response.",
                str(error),
                "Verify that the target is reachable and that the URL is correct.",
            )
        )

    return findings

```

## NodeSentinel/nodesentinel/modules/__init__.py

```python

```

## NodeSentinel/nodesentinel/modules/__pycache__/adapters.cpython-314.pyc

```pyc
[Binary file content not included]
```

## NodeSentinel/nodesentinel/modules/__pycache__/brute_force.cpython-314.pyc

```pyc
[Binary file content not included]
```

## NodeSentinel/nodesentinel/modules/__pycache__/headers.cpython-314.pyc

```pyc
[Binary file content not included]
```

## NodeSentinel/nodesentinel/modules/__pycache__/__init__.cpython-314.pyc

```pyc
[Binary file content not included]
```

## NodeSentinel/nodesentinel/reporter/html_report.py

```python

import html
from datetime import datetime, timezone


def generate_html_report(target, findings):
    severity_counts = {}

    for finding in findings:
        severity = finding.get("severity", "Informational")
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

    severity_summary = ""

    for severity in [
        "Critical",
        "High",
        "Medium",
        "Low",
        "Informational",
    ]:
        count = severity_counts.get(severity, 0)

        severity_summary += f"""
        <div class="summary-card">
            <h3>{html.escape(severity)}</h3>
            <p>{count}</p>
        </div>
        """

    findings_html = ""

    if not findings:
        findings_html = """
        <p class="no-findings">No security findings detected.</p>
        """

    for finding in findings:
        finding_id = html.escape(str(finding.get("id", "N/A")))
        title = html.escape(str(finding.get("title", "Untitled Finding")))
        severity = html.escape(str(finding.get("severity", "Informational")))
        category = html.escape(str(finding.get("category", "General")))
        description = html.escape(str(finding.get("description", "No description provided.")))
        evidence = html.escape(str(finding.get("evidence", "")))
        endpoint = html.escape(str(finding.get("endpoint", "")))
        recommendation = html.escape(str(finding.get("recommendation", "No recommendation provided."))) 
    
        findings_html += f"""
        <div class="finding">
            <h3>{title}</h3>
            <p><strong>ID:</strong> {finding_id}</p>
            <p><strong>Severity:</strong>
                <span class="severity">{severity}</span>
            </p>
            <p><strong>Category:</strong> {category}</p>
            <p><strong>Description:</strong> {description}</p>
            <p><strong>Endpoint:</strong> {endpoint}</p>
            <p><strong>Evidence:</strong> {evidence}</p>
            <p><strong>Recommendation:</strong> {recommendation}</p>
        </div>
        """

    safe_target = html.escape(str(target))
    scan_time = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NodeSentinel Security Report</title>

    <style>
        body {{
            font-family: Arial, sans-serif;
            background: #f4f6f9;
            color: #222;
            margin: 0;
            padding: 30px;
        }}

        .container {{
            max-width: 1000px;
            margin: auto;
        }}

        h1 {{
            color: #16324f;
        }}

        .info {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 25px;
        }}

        .summary {{
            display: flex;
            flex-wrap: wrap;
            gap: 15px;
            margin-bottom: 25px;
        }}

        .summary-card {{
            background: white;
            padding: 15px;
            border-radius: 8px;
            flex: 1;
            min-width: 120px;
            text-align: center;
        }}

        .summary-card p {{
            font-size: 24px;
            font-weight: bold;
        }}

        .finding {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 15px;
            border-left: 5px solid #d97706;
            overflow-wrap: anywhere;
        }}

        .finding h3 {{
            color: #16324f;
        }}

        .severity {{
            font-weight: bold;
        }}

        .no-findings {{
            background: white;
            padding: 20px;
            border-radius: 8px;
        }}

        footer {{
            margin-top: 30px;
            color: #666;
            font-size: 13px;
        }}
    </style>
</head>

<body>
    <div class="container">

        <h1>NodeSentinel Security Report</h1>

        <div class="info">
            <p><strong>Target:</strong> {safe_target}</p>
            <p><strong>Scan time:</strong> {scan_time}</p>
            <p><strong>Total findings:</strong> {len(findings)}</p>
        </div>

        <h2>Severity Summary</h2>

        <div class="summary">
            {severity_summary}
        </div>

        <h2>Security Findings</h2>

        {findings_html}

        <footer>
            Generated by NodeSentinel.
        </footer>

    </div>
</body>
</html>
"""


def write_html_report(target, findings, output_path):
    html_content = generate_html_report(target, findings)

    with open(output_path, "w", encoding="utf-8") as file:
        file.write(html_content)

    return output_path

```

## NodeSentinel/nodesentinel/reporter/json_report.py

```python

import json
from datetime import datetime, timezone


def build_report(target, findings):
    severity_levels = [
        "Critical",
        "High",
        "Medium",
        "Low",
        "Informational",
    ]

    summary = {
        severity: 0
        for severity in severity_levels
    }

    for finding in findings:
        severity = finding.get("severity", "Informational")

        if severity not in summary:
            summary[severity] = 0

        summary[severity] += 1

    report = {
        "tool": "NodeSentinel",
        "target": target,
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "summary": summary,
        "findings": findings,
    }

    return report


def write_json_report(target, findings, output_path):
    report = build_report(target, findings)

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    return output_path

```

## NodeSentinel/nodesentinel/reporter/__init__.py

```python

```

## NodeSentinel/nodesentinel/reporter/__pycache__/html_report.cpython-314.pyc

```pyc
[Binary file content not included]
```

## NodeSentinel/nodesentinel/reporter/__pycache__/json_report.cpython-314.pyc

```pyc
[Binary file content not included]
```

## NodeSentinel/nodesentinel/reporter/__pycache__/__init__.cpython-314.pyc

```pyc
[Binary file content not included]
```

## NodeSentinel/nodesentinel/__init__.py

```python

```

## NodeSentinel/nodesentinel/__pycache__/__init__.cpython-314.pyc

```pyc
[Binary file content not included]
```

## NodeSentinel/nosql.py

```python
"""NoSQL (MongoDB-style) operator-injection detection."""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from engine import Finding, ScannerModule
from config import Endpoint

ERROR_SIGNATURES = [
    "mongoerror", "mongoservererror", "casterror", "mongoose", "bsontypeerror",
    "unknown operator", "$where", "e11000", "cannot read propert",
]

# (label, operator expression)
OPERATORS: List[Tuple[str, Dict]] = [
    ("$ne", {"$ne": None}),
    ("$gt", {"$gt": ""}),
    ("$regex", {"$regex": ".*"}),
]
WHERE_PAYLOAD = "') || true || ('"

REMEDIATION = (
    "Validate that inputs are plain strings, reject objects/operator keys "
    "(e.g. express-mongo-sanitize), and use schema-typed queries."
)


class NoSQLInjectionModule(ScannerModule):
    name = "nosql"
    description = "Detects NoSQL operator injection ($ne/$gt/$regex) in request parameters."

    def run(self) -> List[Finding]:
        findings: List[Finding] = []
        if not self.cfg.endpoints:
            return [Finding(self.name, "No endpoints configured for NoSQL testing", "info",
                            self.cfg.target, "Pass --endpoint 'POST:/login' or use a config file.")]
        for ep in self.cfg.endpoints:
            findings.extend(self._test_endpoint(ep))
        return findings

    # -- request building -------------------------------------------------
    def _send(self, ep: Endpoint, params: Dict, operator: Optional[Dict] = None, label: str = ""):
        if operator is None:
            data = dict(params)
            kw = self._kwargs(ep.location, data)
        elif ep.location == "json":
            kw = {"json": {k: operator for k in params}}
        else:  # query / form use bracket syntax: key[$ne]=value
            (op, val), = operator.items()
            flat = {f"{k}[{op}]": ("" if val is None else str(val)) for k in params}
            kw = self._kwargs(ep.location, flat)
        return self.client.request(ep.method, ep.path, **kw)

    @staticmethod
    def _kwargs(location: str, data: Dict) -> Dict:
        return {"json": data} if location == "json" else (
            {"params": data} if location == "query" else {"data": data})

    # -- analysis ---------------------------------------------------------
    def _test_endpoint(self, ep: Endpoint) -> List[Finding]:
        label = f"{ep.method} {ep.path}"
        baseline = self._send(ep, ep.params)
        if baseline is None:
            return [Finding(self.name, "Endpoint unreachable", "info", label,
                            "Baseline request failed; see errors.")]
        out: List[Finding] = []
        base_text = baseline.text.lower()
        for op_label, op in OPERATORS:
            resp = self._send(ep, ep.params, op)
            if resp is None:
                continue
            body = resp.text.lower()
            sig = next((s for s in ERROR_SIGNATURES if s in body and s not in base_text), None)
            auth_bypass = baseline.status_code >= 400 and resp.status_code < 400
            status_diff = resp.status_code != baseline.status_code and resp.status_code < 400
            size_diff = (
                resp.status_code == baseline.status_code and len(baseline.content) > 0
                and abs(len(resp.content) - len(baseline.content)) / len(baseline.content) > 0.5
            )
            if auth_bypass:
                out.append(Finding(
                    self.name, f"NoSQL operator injection accepted ({op_label})", "high", label,
                    f"Baseline returned {baseline.status_code}; payload {op_label} returned "
                    f"{resp.status_code}. Likely authentication/filter bypass.", REMEDIATION))
                break
            if sig:
                out.append(Finding(
                    self.name, f"Database error leaked on operator payload ({op_label})", "medium",
                    label, f"Response contains '{sig}' (status {resp.status_code}).", REMEDIATION))
                break
            if status_diff or size_diff:
                out.append(Finding(
                    self.name, f"Behaviour changes with operator payload ({op_label})", "low", label,
                    f"Baseline {baseline.status_code}/{len(baseline.content)}B vs "
                    f"{resp.status_code}/{len(resp.content)}B. Possible injection; verify manually.",
                    REMEDIATION))
                break

            if ep.location == "query":
                resp = self._send(ep, {k: WHERE_PAYLOAD for k in ep.params})
                if (resp is not None and resp.status_code < 400 and baseline.status_code < 400
                        and len(resp.content) > len(baseline.content) * 1.5):
                    out.append(Finding(
                        self.name, "Possible $where / JS injection in query parameter", "high", label,
                        f"Payload {WHERE_PAYLOAD!r} grew response from {len(baseline.content)}B "
                        f"to {len(resp.content)}B (baseline {baseline.status_code}, "
                        f"payload {resp.status_code}).", REMEDIATION))

        
        return out

```

## NodeSentinel/README.md

````markdown
# NodeSentinel

NodeSentinel is a command-line security scanner for Node.js and Express APIs. It helps identify common web application security weaknesses and generates severity-ranked findings in text or JSON format.

The project also provides two functionally identical Express + MongoDB demo applications: one intentionally vulnerable and one hardened. These applications allow NodeSentinel to be evaluated against known security weaknesses and their corresponding protections.

> **Safety:** Only scan systems you own or have explicit permission to test. The vulnerable demo application is strictly for local educational testing. Never expose it to a public network or use real credentials or personal data.

## Features

### Security Detection

- **NoSQL injection:** Tests configured endpoints with MongoDB-style `$ne`, `$gt`, and `$regex` operators.
- **JWT security:** Checks token expiration, weak HMAC secrets, and whether protected endpoints accept unsigned `alg: none` tokens.
- **Security headers, CORS and cookies:** Includes checks for missing security headers, unsafe CORS configurations, and insecure cookie attributes.
- **Brute-force exposure:** Performs a bounded number of login attempts and checks for observable rate-limiting protections.

### Reporting

- Human-readable text output.
- Structured JSON reports.
- Severity-ranked findings.

### Demo Applications

- Vulnerable Express + MongoDB application.
- Hardened Express + MongoDB application.
- Matching API endpoints for comparison.
- Seeded test accounts and sample data.
- Automated end-to-end verification scripts.

## Project Structure

```text
NodeSentinel/
├── nodesentinel/
│   ├── modules/
│   │   ├── headers.py
│   │   └── brute_force.py
│   └── reporter/
│       ├── html_report.py
│       └── json_report.py
├── tests/
│   ├── test_modules.py
│   └── test_reporters.py
├── reports/
│   ├── evaluation-notes.md
│   └── evaluation.json
├── demo-app/
│   ├── vulnerable/
│   ├── secure/
│   ├── package.json
│   ├── docker-compose.yml
│   ├── seed.js
│   └── README.md
├── requirements.txt
└── README.md
```

*The scanner's CLI entry point and any additional engine files should also be included in this structure when confirmed in the repository.*

## Requirements

### Scanner

- Python 3.9 or newer
- pip

### Demo Applications

- Node.js 18 or newer
- npm
- MongoDB 6 or newer, or Docker Desktop / Docker Engine

## Scanner Installation

Clone the repository and enter its directory:

```bash
git clone https://github.com/umaimaa-shahid/NodeSentinel.git
cd NodeSentinel
```

Create and activate a virtual environment.

**Windows PowerShell:**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

**Linux/macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Demo Applications

NodeSentinel includes two Express + MongoDB REST API variants.

| Variant | Directory | Default URL | Database |
|---|---|---|---|
| Vulnerable | `demo-app/vulnerable/` | `http://127.0.0.1:3001` | `demo_vulnerable` |
| Secure | `demo-app/secure/` | `http://127.0.0.1:3002` | `demo_secure` |

Both applications expose matching API routes. The vulnerable application contains deliberate security flaws, while the secure application implements corresponding security controls.

### 1. Start MongoDB

Navigate to the demo application directory:

```bash
cd demo-app
```

Using Docker:

```bash
docker compose up -d
```

Alternatively, start a local MongoDB service on:

```text
mongodb://127.0.0.1:27017
```

### 2. Install Demo Dependencies

From inside `demo-app/`:

```bash
npm run install:all
```

### 3. Configure Environment Variables

The default settings work with local MongoDB. To customize the configuration, copy the example files:

```bash
cp .env.example .env
cp vulnerable/.env.example vulnerable/.env
cp secure/.env.example secure/.env
```

For the secure application, configure a strong random `JWT_SECRET` of at least 32 characters.

### 4. Seed the Databases

From inside `demo-app/`:

```bash
npm run seed
```

This populates both databases with three users and ten sample products.

### 5. Start Both Applications

Open two terminals inside `demo-app/`.

**Terminal 1 — Vulnerable application:**

```bash
npm run start:vulnerable
```

**Terminal 2 — Secure application:**

```bash
npm run start:secure
```

The applications should be available at:

- Vulnerable: `http://127.0.0.1:3001`
- Secure: `http://127.0.0.1:3002`

Verify that both are running:

```bash
curl http://127.0.0.1:3001/api/health
curl http://127.0.0.1:3002/api/health
```

## Demo Test Credentials

| Username | Password | Role |
|---|---|---|
| `admin` | `Admin@123` | admin |
| `alice` | `Alice@123` | user |
| `bob` | `Bob@123` | user |

These credentials are for the local demo environment only.

## API Endpoints

Both demo applications expose the following routes:

| Method | Endpoint | Authentication | Description |
|---|---|---|---|
| GET | `/` | No | App status and session cookie |
| GET | `/api/health` | No | Health check |
| POST | `/api/login` | No | Login and JWT generation |
| POST | `/login` | No | Login alias |
| GET | `/api/profile` | Bearer JWT | Authenticated profile |
| GET | `/api/users/search?name=...` | No | User search |
| GET | `/api/products/search?q=...` | No | Product search |

## Vulnerable vs. Secure Applications

The demo applications cover four security vulnerability classes.

| Vulnerability Class | Vulnerable Application | Secure Application |
|---|---|---|
| NoSQL Injection | Raw request data is used in MongoDB queries, including a `$where` filter. | Input sanitization, strict Joi validation, password hashing, and escaped regex filters. |
| JWT Weaknesses | Weak signing secret, no expiration claim, and acceptance of unsigned tokens. | Strong environment-based secret, HS256 verification, token expiration, and rejection of `alg: none`. |
| Headers, CORS and Cookies | Missing security headers, wildcard CORS with credentials, and insecure cookie attributes. | Helmet security headers, explicit CORS allowlist, and HttpOnly, Secure, SameSite cookie attributes. |
| Brute-Force Exposure | No login rate limiting or account lockout. | Rate limiting, HTTP 429 responses, and account lockout after repeated failed attempts. |

## Running NodeSentinel

Once a demo application is running, use its URL as the scanner target.

### NoSQL Injection Check

```bash
python main.py http://127.0.0.1:3001 \
  --endpoint "POST:/api/login" \
  --modules nosql
```

### JWT Security Check

```bash
python main.py http://127.0.0.1:3001 \
  --login-path "/api/login" \
  --login-creds '{"username":"admin","password":"Admin@123"}' \
  --token-field "token" \
  --protected-path "/api/profile" \
  --modules jwt
```

Repeat the scans against `http://127.0.0.1:3002` to compare the hardened application.

### JSON Output

```bash
python main.py http://127.0.0.1:3001 \
  --modules jwt \
  --output json
```

### Configuration File

Scanner targets and endpoint details can be stored in a JSON configuration file:

```json
{
  "target": "http://127.0.0.1:3001",
  "timeout": 10,
  "verify_tls": true,
  "headers": {
    "X-Scanner": "NodeSentinel"
  },
  "endpoints": [
    {
      "path": "/api/login",
      "method": "POST",
      "params": {
        "username": "nodesentinel",
        "password": "invalid-pass-123"
      },
      "location": "json"
    }
  ],
  "token": null,
  "login_path": "/api/login",
  "login_creds": {
    "username": "admin",
    "password": "Admin@123"
  },
  "token_field": "token",
  "protected_path": "/api/profile",
  "wordlist_path": null
}
```

Run:

```bash
python main.py --config scan.json --modules nosql,jwt
```

Command-line flags override configuration-file values.

## CLI Options

| Option | Description |
|---|---|
| `url` | Target base URL |
| `-c, --config` | Load settings from a JSON file |
| `-e, --endpoint` | Add a `METHOD:/path` endpoint |
| `-m, --modules` | Select scanner modules |
| `--token` | JWT to analyze |
| `--login-path` | Endpoint used to obtain a JWT |
| `--login-creds` | JSON login credentials |
| `--token-field` | JSON key containing the token |
| `--protected-path` | Protected endpoint for the unsigned-token check |
| `--wordlist` | Additional weak-secret candidates |
| `--timeout` | HTTP request timeout |
| `--insecure` | Disable TLS certificate verification |
| `-o, --output` | Output format: `text` or `json` |

Run the following for the complete built-in help:

```bash
python main.py --help
```

## Testing and Evaluation

Run the Python unit tests from the repository root:

```bash
python -m unittest discover -s tests -t . -v
```

Check Python syntax:

```bash
python -m compileall nodesentinel tests
```

For the demo applications, ensure MongoDB is running, both databases are seeded, and both servers are started.

From inside `demo-app/`, run:

```bash
npm run verify
```

Reset the demo databases after verification:

```bash
npm run seed
```

The evaluation compares scanner results against the known vulnerable and hardened application configurations. It considers detection success, false positives, false negatives, and execution status.

See `reports/evaluation-notes.md` and `reports/evaluation.json` for the evaluation methodology and recorded results.

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | No non-informational findings |
| `1` | One or more low, medium, high, or critical findings |
| `2` | Invalid configuration or command-line input |

## Safety Notice

The vulnerable demo application intentionally contains exploitable security weaknesses.

- Run both demo applications locally.
- Do not expose the vulnerable application to public networks.
- Do not use real credentials or personal data.
- Only scan applications you own or have explicit permission to test.
````

## NodeSentinel/reports/evaluation-notes.md

```markdown

# NodeSentinel — Evaluation Notes

## 1. Evaluation Objective

The objective of this evaluation is to assess the ability of NodeSentinel to identify selected security misconfigurations in Node.js/Express applications.

The evaluation will compare the scanner's findings against two application configurations:

- Vulnerable application
- Hardened application

The evaluation focuses on HTTP security headers, CORS configuration, cookie security attributes, and brute-force exposure.

## 2. Evaluation Environment

| Component              | Configuration                 |
| ---------------------- | ----------------------------- |
| Scanner                | NodeSentinel                  |
| Scanner language       | Python                        |
| Target framework       | Node.js / Express             |
| Vulnerable application | Pending                       |
| Hardened application   | Pending                       |
| Database               | Pending confirmation          |
| Testing environment    | Local development environment |

## 3. Evaluation Methodology

Each security module will be tested against both application configurations.

For every test:

1. Start the relevant application.
2. Run NodeSentinel against its local target URL.
3. Record the scanner output.
4. Compare the actual findings with the expected findings.
5. Identify missed detections and false positives.
6. Record any limitations affecting the result.

Only controlled tests against the team's own demo applications will be performed.

## 4. Evaluation Metrics

**Detection success:** Whether the scanner identifies the intended security issue.

**False positive:** A security issue reported when the tested configuration does not contain that issue.

**False negative:** An expected security issue that the scanner fails to identify.

**Detection coverage:** The number of intended test conditions successfully detected divided by the number of executed positive test conditions.

**Execution status:** Whether a test is pending, passed, failed, or blocked.

## 5. Planned Test Cases

| ID       | Module           | Application | Expected outcome                          | Status  |
| -------- | ---------------- | ----------- | ----------------------------------------- | ------- |
| EVAL-001 | Security Headers | Vulnerable  | Missing headers identified                | Not run |
| EVAL-002 | Security Headers | Hardened    | Configured headers accepted               | Not run |
| EVAL-003 | CORS             | Vulnerable  | Unsafe CORS identified                    | Not run |
| EVAL-004 | CORS             | Hardened    | Restricted CORS accepted                  | Not run |
| EVAL-005 | Cookie Security  | Vulnerable  | Missing cookie attributes identified      | Not run |
| EVAL-006 | Cookie Security  | Hardened    | Correct cookie attributes accepted        | Not run |
| EVAL-007 | Brute Force      | Vulnerable  | Lack of observable rate limiting reported | Not run |
| EVAL-008 | Brute Force      | Hardened    | Rate-limiting behavior observed           | Not run |

## 6. Current Evaluation Status

The evaluation design and test cases have been prepared.

Execution is pending completion and availability of the vulnerable and hardened Express applications.

No detection rates, false-positive rates, or successful experimental results are claimed at this stage.

## 7. Known Evaluation Limitations

- Security checks depend on the HTTP responses and endpoints accessible to the scanner.
- Cookie evaluation requires actual Set-Cookie responses.
- HSTS evaluation requires HTTPS.
- A limited number of login attempts cannot conclusively prove the absence of rate limiting.
- A rate-limit response does not establish protection against every brute-force strategy.
- Automated configuration checks do not replace manual security testing.
- Results will be limited to the specific demo applications and test conditions used.

```

## NodeSentinel/reports/evaluation.json

```json

{
  "project": "NodeSentinel",
  "evaluation_type": "Security module evaluation",
  "evaluation_status": "Pending integration testing",
  "modules_evaluated": [
    "Security Headers",
    "CORS",
    "Cookie Security",
    "Brute Force Exposure"
  ],
  "test_environment": {
    "vulnerable_application": "Afaf's vulnerable Express application",
    "hardened_application": "Afaf's hardened Express application",
    "scanner": "NodeSentinel Python CLI",
    "testing_method": "Automated scanning with controlled test requests"
  },
  
  "test_cases": [
    {
      "test_id": "EVAL-001",
      "module": "Security Headers",
      "vulnerability_tested": "Missing HTTP security headers",
      "application_variant": "Vulnerable",
      "expected_result": "Scanner identifies missing security headers such as Content-Security-Policy and X-Frame-Options.",
      "actual_result": null,
      "detection_success": null,
      "false_positives": null,
      "execution_status": "NOT_RUN",
      "limitations": [
        "HSTS should only be evaluated on HTTPS responses.",
        "X-Frame-Options may be replaced by an appropriate CSP frame-ancestors directive."
      ]
    },
    {
      "test_id": "EVAL-002",
      "module": "Security Headers",
      "vulnerability_tested": "Missing or incorrectly configured security headers",
      "application_variant": "Hardened",
      "expected_result": "Scanner does not report missing headers that are correctly configured.",
      "actual_result": null,
      "detection_success": null,
      "false_positives": null,
      "execution_status": "NOT_RUN",
      "limitations": [
        "Header presence alone does not prove that the security policy is sufficiently restrictive."
      ]
    },
    {
      "test_id": "EVAL-003",
      "module": "CORS",
      "vulnerability_tested": "Wildcard CORS origin combined with credentials",
      "application_variant": "Vulnerable",
      "expected_result": "Scanner identifies an unsafe wildcard origin and credential configuration.",
      "actual_result": null,
      "detection_success": null,
      "false_positives": null,
      "execution_status": "NOT_RUN",
      "limitations": [
        "CORS behavior depends on the actual response headers and browser enforcement.",
        "A wildcard origin with credentials may be rejected by browsers, so the finding should be interpreted as a configuration issue rather than proof of exploitable access."
      ]
    },
    {
      "test_id": "EVAL-004",
      "module": "CORS",
      "vulnerability_tested": "Overly permissive or unrestricted CORS configuration",
      "application_variant": "Hardened",
      "expected_result": "Scanner does not report the restricted and correctly configured CORS policy as an unsafe wildcard configuration.",
      "actual_result": null,
      "detection_success": null,
      "false_positives": null,
      "execution_status": "NOT_RUN",
      "limitations": [
        "The scanner's tested Origin may not cover every possible origin-handling behavior."
      ]
    },
    {
      "test_id": "EVAL-005",
      "module": "Cookie Security",
      "vulnerability_tested": "Missing HttpOnly, Secure, or SameSite cookie attributes",
      "application_variant": "Vulnerable",
      "expected_result": "Scanner identifies missing cookie security attributes in Set-Cookie responses.",
      "actual_result": null,
      "detection_success": null,
      "false_positives": null,
      "execution_status": "NOT_RUN",
      "limitations": [
        "Cookie checks require an endpoint that actually returns Set-Cookie headers.",
        "Secure cookie behavior should be evaluated over HTTPS.",
        "Cookie requirements can differ depending on the application's authentication design."
      ]
    },
    {
      "test_id": "EVAL-006",
      "module": "Cookie Security",
      "vulnerability_tested": "Missing cookie security attributes",
      "application_variant": "Hardened",
      "expected_result": "Scanner does not report missing attributes when the relevant cookies have correctly configured flags.",
      "actual_result": null,
      "detection_success": null,
      "false_positives": null,
      "execution_status": "NOT_RUN",
      "limitations": [
        "Only cookies returned by the endpoints visited during scanning are evaluated."
      ]
    },
    {
      "test_id": "EVAL-007",
      "module": "Brute Force Exposure",
      "vulnerability_tested": "Absence of observable login rate limiting",
      "application_variant": "Vulnerable",
      "expected_result": "Scanner reports that no rate-limiting behavior was observed after a bounded number of invalid login attempts.",
      "actual_result": null,
      "detection_success": null,
      "false_positives": null,
      "execution_status": "NOT_RUN",
      "limitations": [
        "A small number of requests cannot prove that rate limiting is completely absent.",
        "Rate limiting may be implemented at a proxy, gateway, or infrastructure layer.",
        "Only the configured login endpoint is tested."
      ]
    },
    {
      "test_id": "EVAL-008",
      "module": "Brute Force Exposure",
      "vulnerability_tested": "Login rate-limiting behavior",
      "application_variant": "Hardened",
      "expected_result": "Scanner observes rate-limiting evidence such as HTTP 429, an appropriate Retry-After header, or a relevant rate-limit signal.",
      "actual_result": null,
      "detection_success": null,
      "false_positives": null,
      "execution_status": "NOT_RUN",
      "limitations": [
        "A rate-limit response is evidence of rate limiting but does not establish that the implementation is effective against every brute-force strategy.",
        "HTTP 423 alone may indicate a locked account rather than rate limiting."
      ]
    }
  ],
  "overall_false_positives": null,
  "overall_limitations": [
    "Evaluation is limited to the endpoints and responses accessible to the scanner.",
    "Detection results depend on the accuracy of the demo application's vulnerable and hardened configurations.",
    "Automated checks cannot establish the absence of every possible security vulnerability.",
    "Findings require manual interpretation and validation."
  ],
  "evaluation_summary": {
    "total_test_cases": 8,
    "successful_detections": null,
    "failed_detections": null,
    "false_positives_count": null,
    "pending_test_cases": 8
  }
}

```

## NodeSentinel/requirements.txt

```txt
requests>=2.31.0,<3.0
```

## NodeSentinel/scan-secure.json

```json
{
  "target": "http://127.0.0.1:3002",
  "login_path": "/api/login",
  "login_creds": {
    "username": "admin",
    "password": "Admin@123"
  },
  "token_field": "token",
  "protected_path": "/api/profile",  "endpoints": [
    { "path": "/api/login", "method": "POST", "location": "json" },
    { "path": "/api/users/search", "method": "GET", "location": "query",
      "params": { "username": "nobody" } },
    { "path": "/api/products/search", "method": "GET", "location": "query",
      "params": { "q": "nonexistent_item_999" } }
  ]

}

```

## NodeSentinel/scan-vulnerable.json

```json
{
  "target": "http://127.0.0.1:3001",
  "login_path": "/api/login",
  "login_creds": {
    "username": "admin",
    "password": "Admin@123"
  },
  "token_field": "token",
  "protected_path": "/api/profile",
    "endpoints": [
    { "path": "/api/login", "method": "POST", "location": "json" },
    { "path": "/api/users/search", "method": "GET", "location": "query",
      "params": { "username": "nobody" } },
    { "path": "/api/products/search", "method": "GET", "location": "query",
      "params": { "q": "nonexistent_item_999" } }
  ]
}

```

## NodeSentinel/test.md

````markdown
# NodeSentinel Demo-App Verification & Test Results

This document records the live end-to-end verification results executed against both Express + MongoDB demo applications on branch `demo-app`.

## Test Environment

| Component | Configuration |
| --- | --- |
| **MongoDB** | Docker `mongo:7` (`nodesentinel-mongo`) on `127.0.0.1:27017` |
| **Vulnerable App** | `http://127.0.0.1:3001` (DB: `demo_vulnerable`) |
| **Secure App** | `http://127.0.0.1:3002` (DB: `demo_secure`) |
| **Verification Script** | `npm run verify` (`demo-app/verify.js`, Node.js native `fetch`) |

---

## 1. MongoDB Startup & Connectivity

Command: `docker compose up -d` inside `demo-app/`

```text
NAME                 IMAGE     COMMAND                  SERVICE   CREATED         STATUS                  PORTS
nodesentinel-mongo   mongo:7   "docker-entrypoint.s…"   mongodb   2 seconds ago   Up Less than a second   127.0.0.1:27017->27017/tcp
MongoDB reachable on 127.0.0.1:27017
```

---

## 2. Database Seeding Confirmation

Command: `npm run seed`

```text
[seed] Seeding vulnerable and secure MongoDB databases...
[seed] Seeded 'demo_vulnerable': 3 users, 10 products.
[seed] Seeded 'demo_secure': 3 users, 10 products.
[seed] Done.
```

Verified documents in both databases:

| Database | Seeded Users | Seeded Products |
| --- | --- | --- |
| `demo_vulnerable` | `admin` (`admin`), `alice` (`user`), `bob` (`user`) | 10 |
| `demo_secure` | `admin` (`admin`), `alice` (`user`), `bob` (`user`) | 10 |

---

## 3. Server Startup

- **Vulnerable (`:3001`):**
  ```text
  [vulnerable] Connected to MongoDB: demo_vulnerable
  [vulnerable] Server listening on http://127.0.0.1:3001
  [vulnerable] WARNING: Deliberately vulnerable test target. Local lab use only.
  ```
- **Secure (`:3002`):**
  ```text
  [secure] Connected to MongoDB: demo_secure
  [secure] Server listening on http://127.0.0.1:3002
  ```

---

## 4. Live Database Verification Results (`npm run verify`)

### PASS / FAIL Summary Table (9/9 Passed)

| Check | Result | Real Output / Details |
| --- | --- | --- |
| Health check (`:3001` & `:3002`) | **PASS** | `vuln=200(demo_vulnerable), secure=200(demo_secure)` |
| a. Normal login (`admin/Admin@123`) | **PASS** | `vuln=200 token=true, secure=200 token=true` |
| b1. NoSQL login (`{"$ne": null}`) | **PASS** | `vuln=200, secure=400` |
| b2. NoSQL login (`{"$gt": ""}`) | **PASS** | `vuln=200, secure=400` |
| c. Products search (`$where`) | **PASS** | `vuln(baseline=0, where=10), secure(where=0)` |
| d. Brute-force (6 wrong logins) | **PASS** | `vuln=[401,401,401,401,401,401], secure=[401,401,429,429,429,429]` |
| e1. JWT weak secret (`"secret123"`) | **PASS** | `vuln=200, secure=401` |
| e2. JWT `alg:none` acceptance/rejection | **PASS** | `vuln=200, secure=401` |
| f. Set-Cookie security flags | **PASS** | `vuln(H=false,S=false,SS=false) vs secure(H=true,S=true,SS=true)` |

---

### Set-Cookie Header Inspection (Login Response)

| Application | `Set-Cookie` Header | `HttpOnly` | `Secure` | `SameSite` |
| --- | --- | --- | --- | --- |
| **Vulnerable (`:3001`)** | `session_id=<jwt>; Path=/` | `false` | `false` | `false` |
| **Secure (`:3002`)** | `session_id=<jwt>; Max-Age=900; Path=/; Expires=...; HttpOnly; Secure; SameSite=Strict` | `true` | `true` | `true` (`Strict`) |

---

## 5. Post-Test Database Reset

After running `npm run verify`, `npm run seed` was executed to clear any failed-attempt / lockout state in `demo_secure`:

```text
[seed] Seeding vulnerable and secure MongoDB databases...
[seed] Seeded 'demo_vulnerable': 3 users, 10 products.
[seed] Seeded 'demo_secure': 3 users, 10 products.
[seed] Done.
```

---

## 6. Negative, Error-Path & Boundary Tests (Expected Failures / Rejections)

To confirm that both applications fail closed on malformed requests and that `secure` enforces both account lockout (`423`) and IP rate limiting (`429`), the following negative test cases were executed against the live servers:

| Negative / Boundary Test | Vulnerable (`:3001`) | Secure (`:3002`) | Observed Behavior |
| --- | --- | --- | --- |
| Unauthenticated `GET /api/profile` (no token) | `401` | `401` | Both reject missing Authorization header |
| Malformed JWT (`Bearer not-a-jwt`) on `/api/profile` | `401` | `401` | Both reject malformed tokens |
| Wrong-secret JWT on `/api/profile` | `401` | `401` | Both reject invalid HMAC signatures |
| Expired JWT (`exp` in past) on `/api/profile` | `401` | `401` | Both reject tokens with expired `exp` claim |
| Query NoSQLi `GET /api/users/search?name[$ne]=` | `200` (`count=3`: `admin,alice,bob`) | `400` (`Invalid search query parameter`) | Vulnerable dumps all 3 users; Secure rejects operator object |
| Unknown route `GET /api/does-not-exist` | `404` | `404` | Both return 404 |
| Untrusted `Origin: https://evil.example` on `GET /` | `ACAO=*` | `ACAO=null` (omitted) | Vulnerable sends wildcard CORS; Secure omits header |
| 6 consecutive wrong passwords for `bob` | `401,401,401,401,401,401` | `401,401,401,401,423,429` | Vulnerable never blocks; Secure locks account (`423`) on attempt 5 and rate-limits (`429`) on attempt 6 |
| Missing `password` field on `POST /api/login` | `400` | `400` (`429` once rate-limited) | Rejects incomplete login payload |

---

## 7. Known Edge Cases & Limitations (Where Checks Fail or Miss)

Useful for the project's security analysis (false negatives & test-environment limitations):

1. **Weak JWT wordlist mismatch (potential false negative):** `vulnerable/` signs tokens with `secret123` by default. If the scanner runs without `--wordlist` containing `secret123`, its default 20-word list will miss the weak secret unless `secret123` is added or `JWT_SECRET=secret` is set.
2. **HSTS & `Secure` cookie over local HTTP:** Both demo servers run over `http://127.0.0.1`. While `secure/` sends `Strict-Transport-Security` and `Set-Cookie: ...; Secure`, browsers and HTTPS-only checks (such as `HDR-003`) require TLS/HTTPS to evaluate HSTS enforcement.
3. **IP rate-limit vs. account lockout ordering:** When running multiple login tests from a single local IP (`127.0.0.1`), `express-rate-limit` (5 requests / 15 min) can return `429` before a specific user hits 5 wrong passwords (`423`). Restarting `secure/` clears the in-memory IP window, and `npm run seed` clears MongoDB's `lockUntil` field.

## How to Re-Run Locally

```bash
cd demo-app
docker compose up -d
npm run seed
# Start vulnerable (:3001) and secure (:3002) in separate terminals, then:
npm run verify
npm run seed
```

````

## NodeSentinel/tests/test_modules.py

```python
import unittest
from unittest.mock import Mock, MagicMock

from nodesentinel.modules import headers, brute_force


class TestHeadersModule(unittest.TestCase):

    def setUp(self):
        self.session = Mock()
        self.response = MagicMock()

        self.response.status_code = 200
        self.response.url = "https://example.com"
        self.response.headers = {
            "Content-Type": "text/html"
        }

        self.response.raw.headers.getlist.return_value = []

        self.session.get.return_value = self.response

    def test_run_returns_list(self):
        findings = headers.run("https://example.com", self.session)

        self.assertIsInstance(findings, list)

    def test_missing_security_headers_are_detected(self):
        findings = headers.run("https://example.com", self.session)

        finding_ids = [finding.get("id", "") for finding in findings]

        self.assertTrue(
            any(finding_id.startswith("HDR-") for finding_id in finding_ids),
            "Expected missing security headers to be reported."
        )

    def test_wildcard_cors_is_detected(self):
        self.response.headers = {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        }

        findings = headers.run("https://example.com", self.session)

        finding_ids = [finding.get("id", "") for finding in findings]

        self.assertTrue(
            any(finding_id.startswith("CORS-") for finding_id in finding_ids),
            "Expected wildcard CORS configuration to be reported."
        )


class TestBruteForceModule(unittest.TestCase):

    def setUp(self):
        self.session = Mock()

        self.response = Mock()
        self.response.status_code = 401
        self.response.headers = {}

        self.session.post.return_value = self.response

    def test_run_returns_list(self):
        findings = brute_force.run("https://example.com", self.session)

        self.assertIsInstance(findings, list)

    def test_login_endpoint_is_tested(self):
        brute_force.run("https://example.com", self.session)

        self.assertTrue(self.session.post.called)

    def test_rate_limit_response_is_detected(self):
        self.response.status_code = 429
        self.response.headers = {
            "Retry-After": "60"
        }

        findings = brute_force.run("https://example.com", self.session)

        finding_ids = [finding.get("id", "") for finding in findings]

        self.assertIn("BRUTE-001", finding_ids)

    def test_missing_rate_limiting_is_reported(self):
        findings = brute_force.run("https://example.com", self.session)

        finding_ids = [finding.get("id", "") for finding in findings]

        self.assertIn("BRUTE-002", finding_ids)


if __name__ == "__main__":
    unittest.main()
```

## NodeSentinel/tests/test_reporters.py

```python
import json
import os
import tempfile
import unittest

from nodesentinel.reporter.json_report import (
    build_report,
    write_json_report,
)

from nodesentinel.reporter.html_report import (
    generate_html_report,
    write_html_report,
)


class TestJSONReporter(unittest.TestCase):

    def setUp(self):
        self.target = "https://example.com"

        self.findings = [
            {
                "id": "HDR-001",
                "title": "Missing Content Security Policy",
                "severity": "High",
                "category": "Security Headers",
                "description": "The target does not have a Content Security Policy.",
                "recommendation": "Configure a suitable Content Security Policy.",
            },
            {
                "id": "BRUTE-002",
                "title": "No rate limiting detected",
                "severity": "Medium",
                "category": "Brute Force",
                "description": "The login endpoint did not show rate-limiting behavior.",
                "recommendation": "Implement login rate limiting.",
            },
        ]

    def test_build_report_returns_dictionary(self):
        report = build_report(self.target, self.findings)

        self.assertIsInstance(report, dict)

    def test_report_contains_target(self):
        report = build_report(self.target, self.findings)

        self.assertEqual(report["target"], self.target)

    def test_report_contains_findings(self):
        report = build_report(self.target, self.findings)

        self.assertEqual(report["total_findings"], 2)
        self.assertEqual(len(report["findings"]), 2)

    def test_report_contains_severity_summary(self):
        report = build_report(self.target, self.findings)

        self.assertIn("summary", report)
        self.assertIsInstance(report["summary"], dict)

        self.assertEqual(report["summary"]["High"], 1)
        self.assertEqual(report["summary"]["Medium"], 1)

    def test_write_json_report_creates_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = os.path.join(temp_dir, "report.json")

            write_json_report(
                self.target,
                self.findings,
                output_path,
            )

            self.assertTrue(os.path.exists(output_path))

            with open(output_path, "r", encoding="utf-8") as file:
                saved_report = json.load(file)

            self.assertEqual(saved_report["target"], self.target)
            self.assertEqual(saved_report["total_findings"], 2)


class TestHTMLReporter(unittest.TestCase):

    def setUp(self):
        self.target = "https://example.com"

        self.findings = [
            {
                "id": "HDR-001",
                "title": "Missing Content Security Policy",
                "severity": "High",
                "category": "Security Headers",
                "description": "The target does not have a Content Security Policy.",
                "recommendation": "Configure a suitable Content Security Policy.",
            },
            {
                "id": "BRUTE-002",
                "title": "No rate limiting detected",
                "severity": "Medium",
                "category": "Brute Force",
                "description": "The login endpoint did not show rate-limiting behavior.",
                "recommendation": "Implement login rate limiting.",
            },
        ]

    def test_generate_html_returns_string(self):
        html = generate_html_report(self.target, self.findings)

        self.assertIsInstance(html, str)

    def test_html_contains_target(self):
        html = generate_html_report(self.target, self.findings)

        self.assertIn(self.target, html)

    def test_html_contains_finding_titles(self):
        html = generate_html_report(self.target, self.findings)

        self.assertIn("Missing Content Security Policy", html)
        self.assertIn("No rate limiting detected", html)

    def test_write_html_report_creates_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = os.path.join(temp_dir, "report.html")

            write_html_report(
                self.target,
                self.findings,
                output_path,
            )

            self.assertTrue(os.path.exists(output_path))

            with open(output_path, "r", encoding="utf-8") as file:
                html = file.read()

            self.assertIn(self.target, html)


if __name__ == "__main__":
    unittest.main()
```

## NodeSentinel/tests/__init__.py

```python

```

## NodeSentinel/tests/__pycache__/test_modules.cpython-314.pyc

```pyc
[Binary file content not included]
```

## NodeSentinel/tests/__pycache__/test_reporters.cpython-314.pyc

```pyc
[Binary file content not included]
```

## NodeSentinel/tests/__pycache__/__init__.cpython-314.pyc

```pyc
[Binary file content not included]
```

## NodeSentinel/__pycache__/config.cpython-314.pyc

```pyc
[Binary file content not included]
```

## NodeSentinel/__pycache__/engine.cpython-314.pyc

```pyc
[Binary file content not included]
```

## NodeSentinel/__pycache__/jwt_check.cpython-314.pyc

```pyc
[Binary file content not included]
```

## NodeSentinel/__pycache__/nosql.cpython-314.pyc

```pyc
[Binary file content not included]
```
