# SKYNET — Complete Architecture Specification
> AI-Powered Distributed Cybersecurity Ecosystem  
> Version 1.0 — Production Design

---

## Table of Contents

1. [System Overview & Philosophy](#1-system-overview--philosophy)
2. [High-Level Architecture Diagram](#2-high-level-architecture-diagram)
3. [Component Deep-Dive](#3-component-deep-dive)
   - 3.1 Cloud Brain (Central Intelligence)
   - 3.2 Website Firewall (WAF Engine)
   - 3.3 Mobile Security Agent
   - 3.4 Threat Intelligence Engine
   - 3.5 AI Rule Generation Engine ⭐ (Priority)
   - 3.6 Threat Correlation Engine
   - 3.7 Security Operations Dashboard
   - 3.8 Remote Deployment System
4. [Database Schema](#4-database-schema)
5. [REST API Specification](#5-rest-api-specification)
6. [AI Rule Generation Engine — Deep Design](#6-ai-rule-generation-engine--deep-design)
7. [Threat Intelligence Pipeline](#7-threat-intelligence-pipeline)
8. [Security Architecture](#8-security-architecture)
9. [Android App Architecture](#9-android-app-architecture)
10. [Deployment & Infrastructure](#10-deployment--infrastructure)
11. [Scalability Strategy](#11-scalability-strategy)
12. [Commercial Product Roadmap](#12-commercial-product-roadmap)

---

## 1. System Overview & Philosophy

### The Core Insight

Every protected node (website, server, mobile device) is simultaneously a **consumer** and a **producer** of security intelligence. When node A in Germany detects a new attack pattern, nodes B through Z worldwide receive protection before the attacker reaches them. This is **Distributed Collective Intelligence**.

### Intelligence Flow

```
[Internet Threats]
       │
       ▼
[SKYNET Sensors] ◄──── Websites, APIs, Mobile Agents, VPS nodes
       │
       ▼
[Threat Intelligence Engine] ──── External feeds (NVD, CISA, MITRE)
       │
       ▼
[Threat Correlation Engine] ──── Pattern matching across all sensors
       │
       ▼
[AI Rule Generation Engine] ──── LLM + rule synthesis
       │
       ▼
[Rule Validation Layer] ──── False-positive testing
       │
       ▼
[Remote Deployment System] ──── Push to all affected nodes
       │
       ▼
[Protected Infrastructure] ──── WAF, NGINX, Mobile VPN
```

### Key Design Principles

| Principle | Meaning |
|---|---|
| **Zero-trust internally** | Every microservice authenticates every request |
| **Sensor-first** | Every protected node reports telemetry continuously |
| **Rule-as-code** | All firewall rules are versioned, auditable, rollback-capable |
| **AI in the loop, not in control** | AI generates, humans (or confidence thresholds) approve |
| **Privacy by design** | Mobile agent only reads metadata, never payload content |

---

## 2. High-Level Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│                        SKYNET CLOUD BRAIN                           │
│                                                                     │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────────┐  │
│  │  FastAPI     │  │  PostgreSQL   │  │  Redis (Cache/Queues)   │  │
│  │  Gateway     │  │  Main DB      │  │                          │  │
│  └──────┬───────┘  └──────────────┘  └──────────────────────────┘  │
│         │                                                           │
│  ┌──────┴────────────────────────────────────────────────────┐      │
│  │              Internal Message Bus (Redis Streams)          │      │
│  └──────┬────────────┬───────────────┬───────────────────────┘      │
│         │            │               │                              │
│  ┌──────▼──┐  ┌──────▼──┐   ┌───────▼────────┐                     │
│  │Threat   │  │  AI Rule│   │   Correlation  │                     │
│  │Intel    │  │  Engine │   │   Engine       │                     │
│  │Service  │  │(LLM+RAG)│   │                │                     │
│  └─────────┘  └─────────┘   └────────────────┘                     │
│                                                                     │
│  ┌─────────────────┐   ┌────────────────────┐                      │
│  │  Rule Validator │   │  Deployment Service │                      │
│  └─────────────────┘   └────────────────────┘                      │
└─────────────────────────────────────────────────────────────────────┘
         │                       │                      │
         ▼                       ▼                      ▼
┌─────────────────┐   ┌──────────────────┐   ┌─────────────────────┐
│  SKYNET WAF     │   │  SKYNET MOBILE   │   │  SKYNET DASHBOARD   │
│                 │   │  AGENT (Android) │   │                     │
│  NGINX +        │   │                  │   │  React / Next.js    │
│  ModSecurity +  │   │  VPNService +    │   │  Web + Mobile       │
│  Custom Agents  │   │  Traffic Monitor │   │  Responsive         │
└─────────────────┘   └──────────────────┘   └─────────────────────┘
```

---

## 3. Component Deep-Dive

---

### 3.1 Cloud Brain (Central Intelligence)

The Cloud Brain is the **nervous system** of SKYNET. It never sleeps, never stops learning.

#### Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| API Gateway | FastAPI + Uvicorn | High-performance async REST |
| Task Queue | Celery + Redis | Async processing of intel |
| Message Bus | Redis Streams | Internal event routing |
| Primary DB | PostgreSQL 16 | Persistent storage |
| Cache | Redis 7 | Fast lookups, session storage |
| Search | PostgreSQL + pg_trgm | Full-text threat search |
| Object Storage | MinIO (or S3) | Rule artifacts, reports |
| Secrets | HashiCorp Vault | API keys, credentials |
| Container | Docker + Compose | Service orchestration |

#### Microservices

```
cloud-brain/
├── gateway/              # API Gateway, rate limiting, auth
├── threat-intel/         # CVE ingestion, IOC collection
├── ai-rule-engine/       # LLM-based rule generation ⭐
├── correlation-engine/   # Cross-sensor pattern matching
├── rule-validator/       # Test rules before deployment
├── deployment-service/   # Push rules to WAF nodes
├── reporting-service/    # Generate PDF/CSV reports
├── notification-service/ # Alerts, webhooks, push notifications
└── dashboard-api/        # Dashboard backend endpoints
```

#### Internal Communication

All internal services communicate via **Redis Streams**:

- `skynet:intel:new` → New threat detected
- `skynet:rule:generated` → AI produced a rule candidate
- `skynet:rule:validated` → Rule passed testing
- `skynet:rule:deployed` → Rule sent to nodes
- `skynet:attack:detected` → WAF sensor reported an attack
- `skynet:correlation:hit` → Correlation engine found a match

---

### 3.2 Website Firewall (WAF Engine)

The WAF is the **frontline defender** deployed on customer servers.

#### Architecture

```
[Internet Traffic]
       │
       ▼
[NGINX Reverse Proxy]
       │
       ├──► [ModSecurity v3] — OWASP CRS + Custom SKYNET Rules
       │
       ├──► [SKYNET WAF Agent] — Python sidecar
       │         │
       │         ├── Rate limiting (Redis-backed)
       │         ├── Bot detection
       │         ├── Threat intelligence lookups
       │         ├── IP reputation check
       │         └── Telemetry reporting → Cloud Brain
       │
       ▼
[Protected Application]
```

#### Detection Capabilities

| Attack Type | Detection Method | Action |
|---|---|---|
| SQL Injection | ModSecurity CRS + custom regex | Block + report |
| XSS | ModSecurity CRS + regex | Block + report |
| Path Traversal | ModSecurity CRS + regex | Block + report |
| CSRF | Token validation | Block |
| Credential Stuffing | Rate limiting + breach DB check | CAPTCHA / Block |
| Bot Detection | User-agent fingerprint + behavior | Block / Challenge |
| DDoS | Rate limiting + threshold rules | Block |
| RCE Attempts | Signature matching | Block + ALERT |
| SSRF | URL pattern analysis | Block + report |
| Log4Shell | Payload scanning | Block + report |
| Scanner Detection | sqlmap/nmap/nuclei signatures | Block + flag IP |

#### SKYNET WAF Agent (Python Sidecar)

```python
# Conceptual structure
class SkynetWAFAgent:
    def __init__(self):
        self.cloud_brain_client = CloudBrainClient()
        self.ip_reputation = IPReputationCache()
        self.rule_engine = DynamicRuleEngine()
        self.telemetry = TelemetryReporter()

    async def process_request(self, request: Request) -> Decision:
        # 1. IP Reputation check (Redis cache < 1ms)
        if await self.ip_reputation.is_blocked(request.ip):
            return Decision.BLOCK

        # 2. Dynamic rule evaluation
        rule_result = await self.rule_engine.evaluate(request)
        if rule_result.should_block:
            await self.telemetry.report_attack(request, rule_result)
            return Decision.BLOCK

        # 3. Rate limiting check
        if await self.check_rate_limit(request):
            return Decision.RATE_LIMIT

        # 4. Report clean request (for baseline learning)
        await self.telemetry.report_clean(request)
        return Decision.ALLOW
```

#### Rule Format (NGINX + ModSecurity compatible)

```nginx
# SKYNET Rule: Block SQL Injection
SecRule ARGS "@detectSQLi" \
    "id:100001,\
    phase:2,\
    block,\
    capture,\
    t:none,t:urlDecodeUni,\
    msg:'SKYNET: SQL Injection Detected',\
    logdata:'Matched Data: %{TX.0} in %{MATCHED_VAR_NAME}: %{MATCHED_VAR}',\
    tag:'SKYNET/AI_GENERATED',\
    tag:'attack-sqli',\
    severity:'CRITICAL',\
    setvar:'tx.anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
```

#### Deployment Model

Each customer runs a **SKYNET WAF Node** which is:

```
Customer Server
├── NGINX (with ModSecurity)
├── skynet-agent (Docker container)
│   ├── Pulls rules from Cloud Brain every 60s
│   ├── Reports attack telemetry every 10s
│   └── Exposes local API for management
└── skynet-rule-cache (Redis, local)
```

---

### 3.3 Mobile Security Agent

An Android VPN-based traffic analysis and protection agent.

#### Technology Stack

| Layer | Technology |
|---|---|
| Language | Kotlin |
| VPN | Android VPNService API |
| Packet Parsing | Custom Kotlin library + TunIO |
| DNS | DNS-over-HTTPS (Cloudflare / Custom) |
| UI | Jetpack Compose |
| Background | WorkManager + Foreground Service |
| Reporting | Retrofit + OkHttp → Cloud Brain |
| Storage | Room DB (local threat cache) |

#### What It Can See (Without Root)

The VPNService API creates a local TUN interface. The agent can read:

- ✅ DNS queries (domain names being resolved)
- ✅ HTTPS destination IP addresses
- ✅ Server Name Indication (SNI) from TLS ClientHello
- ✅ Port numbers and protocols
- ✅ Connection frequency and volume patterns
- ❌ HTTPS payload content (encrypted — intentionally NOT read)

#### Core Features

**1. DNS Protection**

```kotlin
class DnsProtector {
    fun analyze(query: DnsQuery): DnsDecision {
        // Check local threat cache first (offline-capable)
        if (localThreatDb.isMalicious(query.domain)) {
            return DnsDecision.BLOCK
        }
        // Check threat intelligence API
        val reputation = cloudBrain.checkDomain(query.domain)
        return when (reputation.category) {
            MALWARE, PHISHING, C2 -> DnsDecision.BLOCK
            SUSPICIOUS -> DnsDecision.WARN
            else -> DnsDecision.ALLOW
        }
    }
}
```

**2. ARP Spoofing Detection**

```kotlin
class ArpMonitor {
    fun detectSpoofing(arpPackets: List<ArpPacket>): ArpAlert? {
        // Gateway MAC changed? ARP spoofing.
        if (gatewayMacChanged(arpPackets)) {
            return ArpAlert.GATEWAY_MAC_CHANGED
        }
        // Multiple IPs claiming same MAC?
        if (duplicateMacDetected(arpPackets)) {
            return ArpAlert.DUPLICATE_MAC
        }
        return null
    }
}
```

**3. SNI-Based Domain Inspection**

```kotlin
class TlsInspector {
    fun extractSni(tlsClientHello: ByteArray): String? {
        // Parse TLS ClientHello extension 0x0000 (server_name)
        return TlsParser.extractServerName(tlsClientHello)
    }
}
```

**4. Telemetry Reporting**

The mobile agent reports to Cloud Brain in batches:

```json
{
  "sensor_id": "mobile-abc123",
  "sensor_type": "android_agent",
  "timestamp": "2026-09-25T07:00:00Z",
  "events": [
    {
      "type": "dns_query",
      "domain": "maliciousdomain.xyz",
      "action": "blocked",
      "category": "malware_c2"
    },
    {
      "type": "suspicious_connection",
      "destination_ip": "185.220.101.42",
      "port": 9001,
      "protocol": "TCP",
      "note": "Known Tor exit node"
    }
  ]
}
```

---

### 3.4 Threat Intelligence Engine

Continuous collection and processing of threat data from external and internal sources.

#### Source Categories

| Category | Sources | Frequency |
|---|---|---|
| CVE Feeds | NVD API, MITRE CVE | Every 15 min |
| Government Alerts | CISA KEV, NCSC | Every 1 hour |
| Malware IOCs | AbuseIPDB, VirusTotal | Every 30 min |
| Domain Blocklists | URLhaus, OpenPhish, PhishTank | Every 1 hour |
| IP Reputation | Shodan, GreyNoise, AbuseIPDB | Every 6 hours |
| OSINT | Twitter/X security accounts | Every 30 min |
| Internal Sensors | SKYNET WAF nodes, Mobile agents | Continuous |
| Research Papers | arXiv, Security blogs | Daily |

#### Processing Pipeline

```
[Raw Intel Source]
       │
       ▼
[Ingestion Worker] — normalizes, deduplicates
       │
       ▼
[Enrichment Layer]
  ├── GeoIP lookup
  ├── ASN lookup
  ├── WHOIS data
  ├── Historical context
  └── Confidence scoring
       │
       ▼
[Classification Layer]
  ├── Attack type tagging
  ├── Severity scoring
  └── Affected technology mapping
       │
       ▼
[Threat Intelligence Database]
       │
       ├──► [AI Rule Engine] — trigger rule generation
       └──► [Dashboard API] — surface to customers
```

#### Confidence Scoring Algorithm

```python
def calculate_confidence(ioc: IOC) -> float:
    score = 0.0

    # Source reliability
    source_weights = {
        "cisa_kev": 0.95,      # Government - highest trust
        "nvd": 0.90,            # Official CVE database
        "internal_detection": 0.85,  # Our own sensors
        "virustotal": 0.80,
        "abuseipdb": 0.70,
        "community_feed": 0.50,
    }
    score += source_weights.get(ioc.source, 0.40)

    # Corroboration bonus
    if ioc.seen_by_multiple_sources:
        score = min(score + 0.15, 1.0)

    # Recency decay
    age_hours = (now() - ioc.first_seen).hours
    if age_hours < 24:
        score = min(score + 0.10, 1.0)
    elif age_hours > 720:  # 30 days
        score = max(score - 0.20, 0.0)

    # Internal sensor confirmation
    if ioc.confirmed_by_internal_sensor:
        score = min(score + 0.20, 1.0)

    return round(score, 3)
```

---

### 3.5 AI Rule Generation Engine ⭐

This is the most critical and differentiating component.

> **See Section 6 for the complete deep-design of this engine.**

Summary:

- Uses **LLM (GPT-4o / Claude / local Mistral)** for rule synthesis
- Uses **RAG** (Retrieval-Augmented Generation) with a vector store of existing rules
- Validates rules in a **sandboxed environment** before deployment
- Rules are versioned in Git-like commit history
- Human-in-the-loop **approval workflow** for high-impact rules
- Confidence threshold auto-deployment for low-risk rules

---

### 3.6 Threat Correlation Engine

The engine that turns a **distributed sensor network** into **collective intelligence**.

#### Core Algorithm

```python
class ThreatCorrelationEngine:
    """
    When the same IOC (IP, domain, hash, pattern) is seen across
    multiple sensors, confidence compounds — triggering automatic
    rule generation and deployment.
    """

    async def process_event(self, event: SensorEvent):
        # Find related events in the last 24 hours
        related = await self.find_related_events(event)

        if not related:
            # First occurrence — store and wait
            await self.store_event(event)
            return

        # Build correlation cluster
        cluster = CorrelationCluster(trigger=event, related=related)

        # Calculate correlation confidence
        confidence = self.calculate_cluster_confidence(cluster)

        if confidence > THRESHOLD_AUTO_RULE:
            # Automatically generate a rule
            await self.rule_engine.generate_from_cluster(cluster)
        elif confidence > THRESHOLD_ALERT:
            # Alert security team
            await self.notifications.send_alert(cluster)

        # Update all related events with cross-references
        await self.update_cluster_metadata(cluster)

    def calculate_cluster_confidence(self, cluster: CorrelationCluster) -> float:
        # Factors:
        # - Number of unique sensors that reported this IOC
        # - Geographic diversity of sensors
        # - Time distribution (rapid spread = higher confidence)
        # - Sensor types (mobile + WAF = higher than WAF alone)
        # - IOC type (C2 domain = higher priority than suspicious IP)
        ...
```

#### Correlation Scenarios

**Scenario 1: Domain Seen in Mobile + WAF**

```
t=0:00  Mobile Agent (User in India)     → maliciousdomain.xyz DNS query
t=0:45  WAF Sensor (Server in Germany)   → maliciousdomain.xyz in HTTP Referer
t=1:00  Correlation Engine matches both
t=1:05  Confidence: 0.85 → AUTO RULE GENERATED
t=1:10  Rule deployed to all WAF sensors + mobile blocklist updated
```

**Scenario 2: Same IP Scanning Multiple Customers**

```
t=0:00  Customer A WAF → 185.220.101.42 SQL injection attempt
t=0:30  Customer B WAF → 185.220.101.42 path traversal attempt
t=1:00  Customer C WAF → 185.220.101.42 RCE probe
t=1:05  Correlation Engine: same IP, 3 sensors, 3 attack types
t=1:10  Confidence: 0.92 → AUTO BLOCK all customers + Community report
```

**Scenario 3: CVE + Active Exploitation**

```
t=0:00  Threat Intel: CVE-2026-1234 (WordPress RCE) published
t=0:15  WAF Sensor: probe matching CVE-2026-1234 pattern detected
t=0:20  Correlation Engine: CVE + active probe = CRITICAL
t=0:25  AI Engine: generates WordPress protection rule
t=0:30  Rule deployed to all WordPress customers (auto)
```

---

### 3.7 Security Operations Dashboard

A modern, real-time web application for monitoring and managing SKYNET.

#### Technology Stack

| Layer | Technology |
|---|---|
| Framework | Next.js 14 (App Router) |
| UI Library | Shadcn/ui + Radix UI |
| Styling | Tailwind CSS |
| Charts | Recharts / D3.js |
| Real-time | WebSockets (FastAPI) |
| Maps | Leaflet.js |
| State | Zustand |
| Auth | JWT + NextAuth.js |

#### Dashboard Pages

**1. Overview (Command Center)**
- Live attack counter (updating every second)
- Threat score gauge (0–100)
- World map with attack origins (real-time)
- Top 10 attacking IPs
- Top 10 targeted endpoints
- Recent attacks feed (WebSocket)
- System health indicators

**2. Rules Management**
- All active rules with effectiveness stats
- AI-generated rules pending approval
- Rule editor (NGINX / ModSecurity syntax)
- One-click enable/disable
- Rule history and rollback
- Deploy button

**3. Threat Intelligence**
- Latest CVEs with AI summaries
- Active attack campaigns
- IOC search (IP / domain / hash)
- Custom threat feed subscriptions

**4. Assets**
- All protected websites/servers/mobile agents
- Per-asset threat timeline
- Per-asset rule configuration
- Deployment status

**5. Reports**
- Daily / Weekly / Monthly reports
- Attack geography heatmap
- Category breakdown (SQLi, XSS, etc.)
- Rule effectiveness metrics
- Export: PDF, CSV

**6. Deploy**
- Quick deploy panel
- Staging vs. Production environments
- Deployment history
- Rollback

**7. Settings**
- API key management
- Notification preferences
- Team management (Enterprise)
- Billing

---

### 3.8 Remote Deployment System

Enables zero-SSH rule deployment from phone or web.

#### Deployment Flow

```
[Admin initiates deploy] — web or mobile
         │
         ▼
[Deployment API] — validates JWT, checks permissions
         │
         ▼
[Pre-deploy validation]
  ├── Rule syntax check
  ├── Conflict detection
  └── Staging environment test
         │
         ▼
[Deployment Queue] — Redis Streams
         │
         ▼
[WAF Agent on customer server polls queue]
  ├── Downloads new rule bundle (signed)
  ├── Validates signature
  ├── Applies to NGINX/ModSecurity
  └── Reports success/failure back
         │
         ▼
[Deployment status updated in dashboard]
         │
         ▼
[Admin receives push notification]
```

#### Security Controls for Deployment

- Rules signed with SKYNET private key (Ed25519)
- Agent verifies signature before applying
- Staged rollout: test on 10% of nodes first
- Automatic rollback if error rate increases >5%
- All deployments logged with who/what/when/why

---

## 4. Database Schema

### PostgreSQL Schema Design

#### Core Tables

```sql
-- ==========================================
-- ORGANIZATIONS (Multi-tenant root)
-- ==========================================
CREATE TABLE organizations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            VARCHAR(255) NOT NULL,
    slug            VARCHAR(100) UNIQUE NOT NULL,
    plan            VARCHAR(50) NOT NULL DEFAULT 'free',  -- free, pro, enterprise
    api_key         VARCHAR(64) UNIQUE NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    settings        JSONB NOT NULL DEFAULT '{}'
);

-- ==========================================
-- USERS
-- ==========================================
CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email           VARCHAR(255) UNIQUE NOT NULL,
    password_hash   VARCHAR(255) NOT NULL,
    role            VARCHAR(50) NOT NULL DEFAULT 'viewer', -- admin, operator, viewer
    full_name       VARCHAR(255),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    last_login_at   TIMESTAMPTZ,
    mfa_secret      VARCHAR(255),           -- TOTP secret (encrypted)
    mfa_enabled     BOOLEAN DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ==========================================
-- ASSETS (Protected websites / servers / mobile)
-- ==========================================
CREATE TABLE assets (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name            VARCHAR(255) NOT NULL,
    asset_type      VARCHAR(50) NOT NULL,   -- website, vps, mobile_agent, api
    hostname        VARCHAR(255),
    ip_address      INET,
    sensor_key      VARCHAR(64) UNIQUE NOT NULL,  -- WAF agent auth key
    last_seen_at    TIMESTAMPTZ,
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    config          JSONB NOT NULL DEFAULT '{}',  -- per-asset settings
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ==========================================
-- THREAT INTELLIGENCE (IOCs)
-- ==========================================
CREATE TABLE threat_indicators (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    indicator_type  VARCHAR(50) NOT NULL,   -- ip, domain, url, hash, useragent
    indicator_value TEXT NOT NULL,
    category        VARCHAR(100),           -- malware, phishing, c2, scanner, etc.
    severity        VARCHAR(20) NOT NULL DEFAULT 'medium',  -- low, medium, high, critical
    confidence      FLOAT NOT NULL DEFAULT 0.5,  -- 0.0 to 1.0
    source          VARCHAR(100) NOT NULL,
    source_url      TEXT,
    first_seen      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expiry          TIMESTAMPTZ,            -- NULL = never expires
    tags            TEXT[] NOT NULL DEFAULT '{}',
    raw_data        JSONB,
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    UNIQUE (indicator_type, indicator_value)
);

CREATE INDEX idx_ti_type_value ON threat_indicators (indicator_type, indicator_value);
CREATE INDEX idx_ti_confidence ON threat_indicators (confidence DESC);
CREATE INDEX idx_ti_severity ON threat_indicators (severity);
CREATE INDEX idx_ti_last_seen ON threat_indicators (last_seen DESC);
-- Full text search
CREATE INDEX idx_ti_value_gin ON threat_indicators USING gin (to_tsvector('english', indicator_value));

-- ==========================================
-- CVEs
-- ==========================================
CREATE TABLE cves (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cve_id          VARCHAR(30) UNIQUE NOT NULL,  -- CVE-2026-12345
    title           TEXT NOT NULL,
    description     TEXT NOT NULL,
    cvss_score      FLOAT,
    cvss_vector     VARCHAR(100),
    severity        VARCHAR(20),
    affected_products JSONB,               -- [{vendor, product, versions}]
    cwe_ids         TEXT[],
    references      JSONB,
    published_at    TIMESTAMPTZ,
    modified_at     TIMESTAMPTZ,
    exploited_in_wild BOOLEAN DEFAULT FALSE,
    cisa_kev        BOOLEAN DEFAULT FALSE, -- in CISA Known Exploited Vulnerabilities
    ai_summary      TEXT,                  -- LLM-generated plain-English summary
    ai_rule_generated BOOLEAN DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_cves_score ON cves (cvss_score DESC NULLS LAST);
CREATE INDEX idx_cves_published ON cves (published_at DESC);
CREATE INDEX idx_cves_exploited ON cves (exploited_in_wild) WHERE exploited_in_wild = TRUE;

-- ==========================================
-- FIREWALL RULES
-- ==========================================
CREATE TABLE firewall_rules (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID REFERENCES organizations(id),  -- NULL = global rule
    rule_id         VARCHAR(30) UNIQUE NOT NULL,        -- SKYNET-100001
    name            VARCHAR(255) NOT NULL,
    description     TEXT,
    rule_type       VARCHAR(50) NOT NULL,  -- modsecurity, nginx, iptables, dns_block
    rule_content    TEXT NOT NULL,         -- actual rule code
    attack_category VARCHAR(100),          -- sqli, xss, rce, lfi, etc.
    severity        VARCHAR(20) NOT NULL DEFAULT 'medium',
    confidence      FLOAT NOT NULL DEFAULT 0.5,
    is_ai_generated BOOLEAN NOT NULL DEFAULT FALSE,
    source_cve      VARCHAR(30),           -- CVE that triggered this rule
    source_ioc_id   UUID REFERENCES threat_indicators(id),
    status          VARCHAR(20) NOT NULL DEFAULT 'pending',  -- pending, testing, approved, active, disabled, archived
    false_positive_rate FLOAT,            -- measured in staging
    version         INTEGER NOT NULL DEFAULT 1,
    approved_by     UUID REFERENCES users(id),
    approved_at     TIMESTAMPTZ,
    created_by      VARCHAR(50),           -- 'ai_engine', user UUID, 'manual'
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_rules_status ON firewall_rules (status);
CREATE INDEX idx_rules_org ON firewall_rules (org_id);
CREATE INDEX idx_rules_category ON firewall_rules (attack_category);

-- Rule version history
CREATE TABLE firewall_rule_versions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id         UUID NOT NULL REFERENCES firewall_rules(id),
    version         INTEGER NOT NULL,
    rule_content    TEXT NOT NULL,
    changed_by      VARCHAR(100),
    change_reason   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (rule_id, version)
);

-- ==========================================
-- ATTACK EVENTS (WAF Detections)
-- ==========================================
CREATE TABLE attack_events (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES assets(id),
    org_id          UUID NOT NULL REFERENCES organizations(id),
    timestamp       TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Request info
    source_ip       INET NOT NULL,
    source_country  CHAR(2),
    source_asn      VARCHAR(100),
    destination_url TEXT,
    http_method     VARCHAR(10),
    user_agent      TEXT,
    referer         TEXT,

    -- Classification
    attack_type     VARCHAR(100),          -- sqli, xss, rce, lfi, scanner, etc.
    rule_triggered  VARCHAR(30),           -- SKYNET rule ID
    severity        VARCHAR(20),
    action_taken    VARCHAR(20),           -- blocked, challenged, logged, allowed

    -- Payload sample (sanitized)
    payload_snippet TEXT,                  -- first 500 chars, sanitized

    -- Enrichment
    is_known_scanner BOOLEAN DEFAULT FALSE,
    threat_score    INTEGER,               -- 0-100

    -- Correlation
    correlation_cluster_id UUID,

    raw_log         JSONB                  -- full log data
) PARTITION BY RANGE (timestamp);

-- Monthly partitions for performance
CREATE TABLE attack_events_2026_09
    PARTITION OF attack_events
    FOR VALUES FROM ('2026-09-01') TO ('2026-10-01');

CREATE INDEX idx_events_asset ON attack_events (asset_id, timestamp DESC);
CREATE INDEX idx_events_ip ON attack_events (source_ip);
CREATE INDEX idx_events_type ON attack_events (attack_type);
CREATE INDEX idx_events_cluster ON attack_events (correlation_cluster_id);

-- ==========================================
-- CORRELATION CLUSTERS
-- ==========================================
CREATE TABLE correlation_clusters (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cluster_type    VARCHAR(50) NOT NULL,  -- ip_campaign, domain_campaign, exploit_wave
    indicator_value TEXT NOT NULL,
    indicator_type  VARCHAR(50) NOT NULL,
    confidence      FLOAT NOT NULL,
    sensor_count    INTEGER NOT NULL DEFAULT 1,
    sensor_types    TEXT[],                -- ['waf', 'mobile', 'api']
    geography       JSONB,                 -- countries involved
    first_seen      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_count     INTEGER NOT NULL DEFAULT 1,
    auto_rule_generated BOOLEAN DEFAULT FALSE,
    generated_rule_id UUID REFERENCES firewall_rules(id),
    status          VARCHAR(20) DEFAULT 'active',  -- active, resolved, false_positive
    metadata        JSONB
);

-- ==========================================
-- RULE DEPLOYMENTS
-- ==========================================
CREATE TABLE rule_deployments (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id         UUID NOT NULL REFERENCES firewall_rules(id),
    asset_id        UUID REFERENCES assets(id),   -- NULL = all assets
    org_id          UUID REFERENCES organizations(id), -- NULL = all orgs
    deployed_by     UUID REFERENCES users(id),
    deployment_type VARCHAR(20) DEFAULT 'manual', -- manual, auto, rollback
    status          VARCHAR(20) NOT NULL DEFAULT 'pending',  -- pending, in_progress, success, failed, rolled_back
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    affected_nodes  INTEGER DEFAULT 0,
    success_nodes   INTEGER DEFAULT 0,
    failed_nodes    INTEGER DEFAULT 0,
    error_log       TEXT,
    rollback_of     UUID REFERENCES rule_deployments(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ==========================================
-- THREAT INTELLIGENCE SOURCES
-- ==========================================
CREATE TABLE intel_sources (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            VARCHAR(100) NOT NULL,
    source_type     VARCHAR(50) NOT NULL,  -- api, rss, webhook, internal
    url             TEXT,
    api_key_ref     VARCHAR(100),          -- reference to Vault secret
    fetch_interval  INTEGER NOT NULL DEFAULT 3600,  -- seconds
    last_fetched    TIMESTAMPTZ,
    last_success    TIMESTAMPTZ,
    is_active       BOOLEAN DEFAULT TRUE,
    config          JSONB,
    reliability     FLOAT DEFAULT 0.7      -- 0.0 to 1.0
);

-- ==========================================
-- REPORTS
-- ==========================================
CREATE TABLE reports (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id),
    report_type     VARCHAR(50) NOT NULL,  -- daily, weekly, monthly, custom
    period_start    DATE NOT NULL,
    period_end      DATE NOT NULL,
    status          VARCHAR(20) DEFAULT 'pending',  -- pending, generating, ready, failed
    file_path       TEXT,                  -- S3/MinIO path
    generated_at    TIMESTAMPTZ,
    data            JSONB,                 -- summary data
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ==========================================
-- AUDIT LOG
-- ==========================================
CREATE TABLE audit_log (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID REFERENCES organizations(id),
    user_id         UUID REFERENCES users(id),
    action          VARCHAR(100) NOT NULL,  -- rule.created, rule.deployed, user.login, etc.
    resource_type   VARCHAR(50),
    resource_id     UUID,
    ip_address      INET,
    user_agent      TEXT,
    metadata        JSONB,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
) PARTITION BY RANGE (created_at);

-- ==========================================
-- NOTIFICATIONS
-- ==========================================
CREATE TABLE notifications (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id),
    user_id         UUID REFERENCES users(id),
    title           VARCHAR(255) NOT NULL,
    message         TEXT NOT NULL,
    severity        VARCHAR(20) DEFAULT 'info',
    is_read         BOOLEAN DEFAULT FALSE,
    read_at         TIMESTAMPTZ,
    link            TEXT,
    metadata        JSONB,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

---

## 5. REST API Specification

### Base URL
```
https://api.skynet.security/v1
```

### Authentication
```
Authorization: Bearer <JWT_TOKEN>
X-SKYNET-API-Key: <API_KEY>         # for sensor nodes
X-SKYNET-Sensor-Key: <SENSOR_KEY>   # for WAF agents
```

---

### 5.1 Auth Endpoints

```
POST   /auth/login                  # Email/password login
POST   /auth/logout                 # Invalidate token
POST   /auth/refresh                # Refresh JWT
POST   /auth/mfa/setup              # Setup TOTP MFA
POST   /auth/mfa/verify             # Verify TOTP code
POST   /auth/password/reset         # Request password reset
POST   /auth/password/reset/confirm # Confirm reset
```

---

### 5.2 Dashboard API

```
GET    /dashboard/overview          # Summary stats for authenticated org
GET    /dashboard/live-feed         # WebSocket: live attack events
GET    /dashboard/attack-map        # Geo data for attack map
GET    /dashboard/top-attackers     # Top 10 attacking IPs
GET    /dashboard/top-targets       # Top 10 targeted endpoints
GET    /dashboard/threat-score      # Current org threat score
```

**Example Response — `/dashboard/overview`**
```json
{
  "period": "24h",
  "total_requests": 2847392,
  "blocked_requests": 4821,
  "blocked_percentage": 0.169,
  "threat_score": 42,
  "active_rules": 1247,
  "top_attack_types": [
    { "type": "sqli", "count": 1823, "change": "+12%" },
    { "type": "xss", "count": 892, "change": "-3%" },
    { "type": "scanner", "count": 2106, "change": "+45%" }
  ],
  "top_attacker_countries": ["CN", "RU", "US", "DE", "NL"],
  "ai_generated_rules_today": 7,
  "active_campaigns": 3
}
```

---

### 5.3 Threat Intelligence API

```
GET    /intel/indicators            # List IOCs (paginated, filterable)
GET    /intel/indicators/:id        # Single IOC details
POST   /intel/indicators/search     # Search by value/type/category
GET    /intel/cves                  # List CVEs (sorted by score/date)
GET    /intel/cves/:cve_id          # Single CVE details + AI summary
GET    /intel/campaigns             # Active attack campaigns
GET    /intel/feeds                 # List configured intel sources
POST   /intel/feeds                 # Add custom intel source (Enterprise)
DELETE /intel/feeds/:id             # Remove custom source
POST   /intel/check                 # Quick IOC check (IP/domain/hash)
```

**Example — `POST /intel/check`**
```json
// Request
{
  "type": "domain",
  "value": "maliciousdomain.xyz"
}

// Response
{
  "value": "maliciousdomain.xyz",
  "found": true,
  "category": "malware_c2",
  "severity": "critical",
  "confidence": 0.94,
  "sources": ["urlhaus", "skynet_internal", "virustotal"],
  "first_seen": "2026-09-20T14:32:00Z",
  "last_seen": "2026-09-25T06:58:00Z",
  "recommendation": "BLOCK"
}
```

---

### 5.4 Rules API

```
GET    /rules                       # List rules (status, category filters)
GET    /rules/:id                   # Rule details
POST   /rules                       # Create rule (manual)
PUT    /rules/:id                   # Update rule
DELETE /rules/:id                   # Delete/archive rule
POST   /rules/:id/enable            # Enable rule
POST   /rules/:id/disable           # Disable rule
POST   /rules/:id/approve           # Approve AI-generated rule
POST   /rules/:id/reject            # Reject AI-generated rule
GET    /rules/:id/versions          # Version history
POST   /rules/:id/rollback/:version # Rollback to version
GET    /rules/pending-approval      # Rules awaiting human review
POST   /rules/generate              # Trigger AI rule generation for a threat
GET    /rules/stats                 # Rule effectiveness statistics
```

---

### 5.5 Assets API

```
GET    /assets                      # List all protected assets
POST   /assets                      # Register new asset
GET    /assets/:id                  # Asset details
PUT    /assets/:id                  # Update asset config
DELETE /assets/:id                  # Remove asset
GET    /assets/:id/events           # Attack events for asset
GET    /assets/:id/rules            # Rules applied to asset
POST   /assets/:id/rules/:rule_id   # Apply specific rule to asset
GET    /assets/:id/status           # Current health status
GET    /assets/:id/timeline         # Attack timeline
POST   /assets/register-sensor      # WAF agent calls this on startup
```

---

### 5.6 Deployment API

```
GET    /deploy                      # List recent deployments
POST   /deploy                      # Deploy rule(s)
GET    /deploy/:id                  # Deployment status
POST   /deploy/:id/cancel           # Cancel pending deployment
POST   /deploy/:id/rollback         # Rollback deployment
GET    /deploy/history              # Full deployment history
```

**Example — `POST /deploy`**
```json
// Request
{
  "rule_ids": ["SKYNET-100042", "SKYNET-100043"],
  "target": "all",            // "all", "org", "asset_id"
  "environment": "production", // "staging", "production"
  "strategy": "rolling",       // "immediate", "rolling", "canary"
  "canary_percentage": 10,
  "auto_rollback_on_error": true
}

// Response
{
  "deployment_id": "dep-xyz789",
  "status": "in_progress",
  "affected_nodes": 47,
  "estimated_completion": "2026-09-25T07:05:00Z"
}
```

---

### 5.7 Sensor Reporting API (WAF Agents + Mobile)

```
POST   /sensor/events               # Batch event reporting from sensors
POST   /sensor/heartbeat            # Sensor health ping
GET    /sensor/rules/latest         # Sensor polls for latest rules
GET    /sensor/blocklist/ip         # Download IP blocklist
GET    /sensor/blocklist/domain     # Download domain blocklist
POST   /sensor/register             # First-time sensor registration
```

**Example — `POST /sensor/events`**
```json
{
  "sensor_id": "waf-customer123-node1",
  "sensor_key": "sk_...",
  "timestamp": "2026-09-25T07:00:00Z",
  "events": [
    {
      "id": "evt-001",
      "timestamp": "2026-09-25T06:59:55Z",
      "source_ip": "185.220.101.42",
      "attack_type": "sqli",
      "rule_triggered": "SKYNET-100001",
      "action": "blocked",
      "url": "/wp-login.php?user=admin",
      "method": "POST",
      "payload_snippet": "' OR '1'='1",
      "user_agent": "sqlmap/1.7.8"
    }
  ]
}
```

---

### 5.8 Reports API

```
GET    /reports                     # List reports
POST   /reports/generate            # Generate report
GET    /reports/:id                 # Report details
GET    /reports/:id/download        # Download PDF/CSV
```

---

## 6. AI Rule Generation Engine — Deep Design

This is the most important and complex component. Here is the full design.

### 6.1 Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                  AI RULE GENERATION ENGINE                   │
│                                                             │
│  ┌──────────────┐    ┌──────────────┐   ┌───────────────┐  │
│  │  Trigger     │    │  Context     │   │  LLM Chain    │  │
│  │  Manager     │───►│  Builder     │──►│  (Reasoning)  │  │
│  └──────────────┘    └──────────────┘   └───────┬───────┘  │
│                                                 │           │
│  ┌──────────────┐    ┌──────────────┐   ┌───────▼───────┐  │
│  │  Deployment  │    │  Approval    │   │  Rule         │  │
│  │  Queue       │◄───│  Workflow    │◄──│  Validator    │  │
│  └──────────────┘    └──────────────┘   └───────────────┘  │
│                                                             │
│  ┌────────────────────────────────────────────────────────┐ │
│  │                   Rule Knowledge Base                   │ │
│  │  (Vector Store: existing rules + attack patterns)      │ │
│  └────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

### 6.2 Trigger Events

The engine activates when:

| Trigger | Priority | Auto-Deploy |
|---|---|---|
| CISA KEV exploit confirmed | CRITICAL | Yes (confidence > 0.9) |
| CVE with active PoC detected | HIGH | Human approval required |
| Correlation cluster confidence > 0.85 | HIGH | Yes |
| New malware campaign detected | HIGH | Yes |
| Novel attack pattern from sensor | MEDIUM | Human approval |
| Scheduled rule review | LOW | No |

### 6.3 Context Builder

Before calling the LLM, the engine assembles rich context:

```python
class ContextBuilder:
    async def build_context(self, trigger: RuleTrigger) -> RuleContext:
        context = RuleContext()

        # 1. Fetch the threat details
        context.threat = await self.fetch_threat_details(trigger)

        # 2. Find similar existing rules (RAG)
        similar_rules = await self.vector_store.search(
            query=trigger.description,
            limit=5
        )
        context.similar_rules = similar_rules

        # 3. Find related CVEs
        context.related_cves = await self.cve_db.search_related(trigger)

        # 4. Get attack samples from sensors
        context.attack_samples = await self.event_db.get_samples(
            attack_type=trigger.category,
            limit=10
        )

        # 5. Affected technologies
        context.affected_tech = trigger.affected_products

        # 6. Current false positive baselines
        context.fp_baselines = await self.get_fp_baselines(trigger.category)

        return context
```

### 6.4 LLM Prompt Design

```python
SYSTEM_PROMPT = """
You are SKYNET's AI Rule Generation Engine — an expert cybersecurity system
specialized in writing ModSecurity and NGINX firewall rules.

Your rules must:
1. Be syntactically correct (ModSecurity v3 or NGINX config)
2. Have minimal false positives
3. Target specific attack patterns, not broad behavior
4. Include proper logging and scoring
5. Follow SKYNET rule numbering (SKYNET-1XXXXX for AI-generated)
6. Be production-safe immediately

You will be given:
- Threat description and severity
- Attack samples (real payloads captured by sensors)
- Similar existing rules for reference
- Affected technology stack
- False positive sensitivity requirements

Output format: JSON containing rule metadata + rule code.
"""

USER_PROMPT_TEMPLATE = """
THREAT INTELLIGENCE REPORT:
===========================
Threat: {threat.title}
Severity: {threat.severity}
Category: {threat.category}
CVE: {threat.cve_id or 'None'}
Description: {threat.description}

REAL ATTACK SAMPLES (captured from sensors):
============================================
{format_attack_samples(context.attack_samples)}

SIMILAR EXISTING RULES (for pattern reference):
===============================================
{format_existing_rules(context.similar_rules)}

AFFECTED TECHNOLOGIES:
======================
{context.affected_tech}

REQUIREMENTS:
=============
- Rule type: ModSecurity v3
- False positive tolerance: LOW (this is production)
- Include: logging, scoring, tags
- SKYNET rule ID range: SKYNET-1{next_rule_id:05d}

Generate a production-ready ModSecurity rule to protect against this threat.
"""
```

### 6.5 Rule Validation Pipeline

Before any AI-generated rule is deployed:

```python
class RuleValidator:
    async def validate(self, rule: FirewallRule) -> ValidationResult:
        results = []

        # 1. Syntax validation
        syntax_result = await self.validate_syntax(rule)
        results.append(syntax_result)
        if not syntax_result.passed:
            return ValidationResult.FAILED(results)  # Stop here

        # 2. False positive testing
        # Send known-good traffic through the rule in a sandbox
        fp_result = await self.test_false_positives(rule)
        results.append(fp_result)
        if fp_result.fp_rate > MAX_FP_RATE:
            return ValidationResult.FAILED(results)

        # 3. True positive testing
        # Send known-bad payloads — must be detected
        tp_result = await self.test_true_positives(rule)
        results.append(tp_result)
        if tp_result.detection_rate < MIN_TP_RATE:
            return ValidationResult.FAILED(results)

        # 4. Performance test
        perf_result = await self.test_performance(rule)
        results.append(perf_result)

        # 5. Conflict check with existing rules
        conflict_result = await self.check_conflicts(rule)
        results.append(conflict_result)

        final_confidence = self.calculate_confidence(results)
        return ValidationResult.PASSED(results, confidence=final_confidence)

    async def test_false_positives(self, rule: FirewallRule) -> FPTestResult:
        """
        Send 10,000 legitimate HTTP requests through the rule.
        Rate must be < 0.01% (1 in 10,000)
        """
        ...

    async def test_true_positives(self, rule: FirewallRule) -> TPTestResult:
        """
        Send known attack payloads from our corpus.
        Detection rate must be > 95%
        """
        ...
```

### 6.6 Human Approval Workflow

```
AI generates rule
       │
       ▼
Automated validation passes
       │
       ├── Confidence > 0.90 AND LOW RISK → AUTO DEPLOY
       │
       └── Confidence < 0.90 OR HIGH RISK → HUMAN REVIEW
                    │
                    ▼
         Dashboard notification sent
                    │
                    ▼
         Admin reviews:
           - Rule code
           - Validation results
           - False positive estimate
           - Attack samples that triggered it
                    │
           ┌────────┴────────┐
           ▼                 ▼
        APPROVE           REJECT
           │                 │
     Deploy to          Archive rule
     production         + AI learns
```

### 6.7 Rule Learning Loop

```python
class RuleLearningFeedback:
    """
    After a rule is deployed, track its real-world performance.
    Feed this back to improve future rule generation.
    """

    async def collect_feedback(self, rule_id: str, period_days: int = 7):
        rule = await self.db.get_rule(rule_id)

        feedback = {
            "rule_id": rule_id,
            "true_positives": await self.count_true_positives(rule_id),
            "false_positives": await self.count_false_positives(rule_id),
            "bypass_attempts": await self.count_bypasses(rule_id),
            "avg_performance_impact": await self.measure_perf_impact(rule_id)
        }

        # Store in vector DB for future RAG retrieval
        await self.vector_store.upsert(
            id=rule_id,
            text=rule.rule_content + "\n" + rule.description,
            metadata={**feedback, "final_effectiveness": feedback["true_positives"] / max(1, feedback["true_positives"] + feedback["false_positives"])}
        )

        # Fine-tune prompt templates based on what worked
        await self.prompt_optimizer.update(feedback)
```

---

## 7. Threat Intelligence Pipeline

### 7.1 Ingestion Workers

Each external source has a dedicated worker:

```python
# Example: NVD CVE Worker
class NvdCveWorker:
    async def fetch_and_process(self):
        # Fetch from NVD API 2.0
        response = await self.http.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={
                "lastModStartDate": self.last_fetch.isoformat(),
                "lastModEndDate": now().isoformat()
            }
        )

        for cve_data in response["vulnerabilities"]:
            cve = self.normalize_cve(cve_data)
            cve.ai_summary = await self.llm.summarize(cve.description)

            # Check if this CVE has active exploitation
            if cve.cvss_score >= 9.0 or cve.cwe_ids intersection HIGH_RISK_CWES:
                # Priority processing — trigger rule generation immediately
                await self.message_bus.publish(
                    "skynet:intel:critical",
                    {"type": "cve", "data": cve.dict()}
                )

            await self.db.upsert_cve(cve)
```

### 7.2 Intel Normalization

All intel is normalized to a common format:

```python
@dataclass
class NormalizedThreat:
    threat_id: str
    threat_type: str           # cve, ioc, campaign, advisory
    title: str
    description: str
    severity: Severity
    confidence: float
    affected_technologies: List[str]
    iocs: List[IOC]            # IPs, domains, hashes
    attack_patterns: List[str] # MITRE ATT&CK TTPs
    source: str
    source_url: str
    published_at: datetime
    raw_data: dict
```

### 7.3 Enrichment Chain

```
[Raw IOC]
   │
   ├──► GeoIP (MaxMind) → country, city, lat/lon
   ├──► ASN Lookup → ISP, organization
   ├──► WHOIS → registration data
   ├──► Historical check → seen before? how many times?
   ├──► Shodan → open ports, banners (for IPs)
   ├──► VirusTotal → multi-engine scan results
   └──► Internal history → our sensor sightings
          │
          ▼
   [Enriched IOC] → stored in threat_indicators
```

---

## 8. Security Architecture

### 8.1 Authentication & Authorization

```
┌─────────────────────────────────────────────────────┐
│              Authentication Layers                   │
│                                                     │
│  Dashboard Users:   JWT (15min) + Refresh (7 days)  │
│  WAF Agents:        Sensor Key (long-lived, rotatable) │
│  Mobile Agents:     Device JWT + Org API Key         │
│  Service-to-Service: mTLS within Kubernetes          │
│  Admin Operations:  JWT + TOTP MFA required          │
└─────────────────────────────────────────────────────┘
```

### 8.2 Role-Based Access Control

| Role | Capabilities |
|---|---|
| `super_admin` | Full system access, platform-wide settings |
| `org_admin` | Full org access, user management, billing |
| `security_operator` | Manage rules, view all, deploy rules |
| `analyst` | View all, create rules, NO deployment |
| `viewer` | Read-only access to org data |
| `sensor` | Report events ONLY, no read access |

### 8.3 Data Protection

| Data Type | Protection |
|---|---|
| User passwords | bcrypt (cost=12) |
| API keys | SHA-256 hash stored, prefix shown |
| MFA secrets | AES-256 encrypted at rest |
| Sensor keys | Hashed, rotatable |
| Attack payloads | Stored sanitized (no full payload) |
| PII in logs | Masked/truncated |
| DB at rest | PostgreSQL TDE or volume encryption |
| Data in transit | TLS 1.3 minimum |

### 8.4 Rule Signing

```python
# Every rule bundle is signed before delivery to WAF agents
import nacl.signing

class RuleSigner:
    def sign_rule_bundle(self, rules: List[FirewallRule]) -> SignedBundle:
        bundle = {
            "version": "1.0",
            "timestamp": now().isoformat(),
            "rules": [r.dict() for r in rules]
        }
        bundle_bytes = json.dumps(bundle, sort_keys=True).encode()
        signature = self.signing_key.sign(bundle_bytes)

        return SignedBundle(
            payload=bundle,
            signature=b64encode(signature.signature).decode()
        )

# WAF agent verifies before applying
class RuleVerifier:
    def verify_and_apply(self, signed_bundle: SignedBundle) -> bool:
        payload_bytes = json.dumps(signed_bundle.payload, sort_keys=True).encode()
        signature = b64decode(signed_bundle.signature)

        try:
            self.verify_key.verify(payload_bytes, signature)
            return True
        except nacl.exceptions.BadSignatureError:
            logger.critical("RULE SIGNATURE VERIFICATION FAILED — rejecting bundle")
            return False
```

### 8.5 Audit Trail

Every significant action produces an audit log entry:

```python
AUDITABLE_ACTIONS = [
    "user.login", "user.logout", "user.login_failed",
    "rule.created", "rule.updated", "rule.deleted",
    "rule.approved", "rule.rejected", "rule.deployed",
    "rule.rolled_back", "asset.registered", "asset.deleted",
    "api_key.created", "api_key.deleted",
    "deployment.initiated", "deployment.completed", "deployment.failed",
    "intel.source.added", "intel.source.removed",
    "settings.changed", "user.invited", "user.removed"
]
```

---

## 9. Android App Architecture

### 9.1 Tech Stack

```
SKYNET Mobile Agent
├── Language: Kotlin
├── UI: Jetpack Compose + Material 3
├── Architecture: MVVM + Clean Architecture
├── VPN: Android VPNService
├── Background: Foreground Service + WorkManager
├── Local DB: Room (threat cache, event log)
├── Networking: Retrofit + OkHttp + Kotlin Coroutines
├── DI: Hilt
├── Notifications: Firebase Cloud Messaging (FCM)
└── Crash: Firebase Crashlytics
```

### 9.2 Module Structure

```
app/
├── core/
│   ├── data/               # Repositories, data sources
│   ├── domain/             # Use cases, entities
│   └── presentation/       # ViewModels
├── vpn/
│   ├── SkynetVpnService    # Android VPNService impl
│   ├── PacketInterceptor   # TUN interface reader
│   ├── DnsInterceptor      # DNS query analysis
│   └── TlsInspector        # SNI extraction
├── threat/
│   ├── ThreatDatabase      # Room DB
│   ├── ThreatSyncWorker    # Background sync from Cloud Brain
│   └── ThreatEvaluator     # Local evaluation engine
├── network/
│   ├── CloudBrainClient    # API client
│   ├── TelemetryReporter   # Event batch reporting
│   └── AuthInterceptor     # JWT attachment
├── ui/
│   ├── home/               # Home screen (protection status)
│   ├── threats/            # Threat log
│   ├── network/            # Network info
│   ├── settings/           # App settings
│   └── onboarding/         # First-run setup
└── notification/
    └── AlertManager        # Security alerts
```

### 9.3 VPN Architecture

```kotlin
class SkynetVpnService : VpnService() {

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val vpnInterface = Builder()
            .addAddress("10.0.0.1", 32)
            .addRoute("0.0.0.0", 0)     // Route all traffic through us
            .addDnsServer("10.0.0.1")    // Our local DNS resolver
            .setSession("SKYNET Protection")
            .establish()

        // Start packet processing coroutine
        scope.launch {
            processPackets(vpnInterface!!)
        }

        return START_STICKY
    }

    private suspend fun processPackets(vpnFd: ParcelFileDescriptor) {
        val inputStream = FileInputStream(vpnFd.fileDescriptor)
        val outputStream = FileOutputStream(vpnFd.fileDescriptor)

        while (isActive) {
            val packet = readPacket(inputStream)

            when {
                packet.isDnsQuery() -> {
                    val decision = dnsInterceptor.analyze(packet.asDnsQuery())
                    if (decision.isBlocked) {
                        // Return NXDOMAIN
                        outputStream.write(buildNxdomainResponse(packet))
                        telemetry.reportDnsBlock(decision)
                    } else {
                        // Forward to secure upstream DNS (DoH)
                        val response = secureResolver.resolve(packet.asDnsQuery())
                        outputStream.write(response.toBytes())
                    }
                }
                packet.isTlsClientHello() -> {
                    val sni = tlsInspector.extractSni(packet)
                    if (sni != null) {
                        threatEvaluator.checkDomain(sni)
                    }
                    // Forward packet unchanged (we don't MITM HTTPS)
                    outputStream.write(packet.toBytes())
                }
                else -> {
                    // Forward unchanged
                    outputStream.write(packet.toBytes())
                }
            }
        }
    }
}
```

---

## 10. Deployment & Infrastructure

### 10.1 Cloud Brain Infrastructure

```yaml
# docker-compose.yml (Development)
services:
  postgres:
    image: postgres:16
    volumes: [pgdata:/var/lib/postgresql/data]
    environment:
      POSTGRES_DB: skynet
      POSTGRES_USER: skynet
      POSTGRES_PASSWORD: ${DB_PASSWORD}

  redis:
    image: redis:7-alpine
    command: redis-server --requirepass ${REDIS_PASSWORD}

  vault:
    image: hashicorp/vault:1.15
    cap_add: [IPC_LOCK]

  gateway:
    build: ./services/gateway
    ports: ["8000:8000"]
    depends_on: [postgres, redis]

  threat-intel:
    build: ./services/threat-intel
    depends_on: [postgres, redis]

  ai-rule-engine:
    build: ./services/ai-rule-engine
    environment:
      OPENAI_API_KEY: ${OPENAI_API_KEY}
    depends_on: [postgres, redis]

  correlation-engine:
    build: ./services/correlation-engine
    depends_on: [postgres, redis]

  deployment-service:
    build: ./services/deployment-service
    depends_on: [postgres, redis]

  dashboard:
    build: ./dashboard
    ports: ["3000:3000"]
```

### 10.2 WAF Node Installation

```bash
# One-line installer for customer servers
curl -fsSL https://install.skynet.security | bash -s -- \
  --org-key="org_xxxxx" \
  --asset-name="my-website" \
  --protected-domain="example.com"
```

The installer:
1. Installs NGINX + ModSecurity
2. Downloads SKYNET WAF Agent Docker image
3. Configures NGINX to use ModSecurity + SKYNET rules
4. Starts the WAF agent (registers with Cloud Brain)
5. Fetches initial rule set
6. Starts reporting telemetry

### 10.3 Production Kubernetes Layout (Phase 2+)

```yaml
Namespace: skynet-core
  Deployments:
    - gateway (3 replicas, HPA)
    - threat-intel (2 replicas)
    - ai-rule-engine (2 replicas, GPU if needed)
    - correlation-engine (2 replicas)
    - deployment-service (2 replicas)
    - dashboard-api (3 replicas, HPA)

Namespace: skynet-data
  StatefulSets:
    - postgres-primary (1)
    - postgres-replica (2)
    - redis-sentinel (3)

Namespace: skynet-monitoring
  Deployments:
    - prometheus
    - grafana
    - loki
    - alertmanager
```

### 10.4 WAF Agent (Customer Server)

```
Customer VPS / Cloud Server
├── /etc/nginx/
│   ├── nginx.conf
│   ├── modsecurity/
│   │   ├── modsecurity.conf
│   │   ├── crs/                     # OWASP Core Rule Set
│   │   └── skynet/                  # SKYNET AI-Generated Rules
│   └── sites-enabled/
│       └── customer-site.conf
├── /opt/skynet/
│   ├── agent/                       # SKYNET WAF Agent
│   │   ├── agent.py                 # Main agent process
│   │   ├── rule_sync.py             # Rule polling
│   │   └── telemetry.py             # Event reporting
│   └── cache/                       # Local rule + blocklist cache
└── /var/log/skynet/                 # Agent logs
```

---

## 11. Scalability Strategy

### 11.1 Data Layer

| Concern | Strategy |
|---|---|
| `attack_events` table | Time-based partitioning (monthly) |
| IOC lookups | Redis cache with TTL, PostgreSQL backing |
| Full-text search | pg_trgm or dedicated OpenSearch |
| Heavy analytics | Read replicas for dashboard queries |
| Rule distribution | CDN edge caching for blocklists |

### 11.2 Service Layer

| Component | Scaling Strategy |
|---|---|
| API Gateway | Horizontal (HPA on CPU/RPS) |
| AI Rule Engine | Scale on queue depth |
| Correlation Engine | Partition by sensor ID |
| Threat Intel | Scale on source count |
| Deployment Service | Fan-out pattern via message queue |

### 11.3 Edge Layer

For large deployments, SKYNET can run a **Regional Rule Distribution Network**:

```
Cloud Brain (Central)
       │
  ┌────┴─────┐
  ▼          ▼
EU Edge    US Edge      ← Regional rule caches
  │          │
WAF Nodes  WAF Nodes    ← Pull from nearest edge
```

This reduces latency for rule pulls from global customers.

### 11.4 Database Connection Pooling

```
FastAPI Services → PgBouncer (connection pool) → PostgreSQL
```

PgBouncer configured in `transaction` mode for maximum connection efficiency.

---

## 12. Commercial Product Roadmap

### Phase 1 — MVP (Months 1–3)

**Goal:** Revenue-generating product with core WAF + Dashboard

Deliverables:
- [ ] Cloud Brain backend (FastAPI + PostgreSQL + Redis)
- [ ] SKYNET WAF Agent (NGINX + ModSecurity + Python sidecar)
- [ ] Basic AI Rule Engine (GPT-4o integration)
- [ ] Security Operations Dashboard (Next.js)
- [ ] Threat Intelligence ingestion (NVD, CISA, AbuseIPDB)
- [ ] One-line WAF installer
- [ ] User auth (email/password + MFA)
- [ ] Basic reporting (daily/weekly)
- [ ] Billing integration (Stripe)

**Pricing:**
- Free: 1 website, basic rules, community intel
- Pro ($29/mo): 5 websites, AI rules, advanced intel
- Business ($99/mo): 25 websites, priority support

---

### Phase 2 — Mobile + Correlation (Months 4–6)

**Goal:** Distributed intelligence network begins working

Deliverables:
- [ ] Android Mobile Agent (VPN-based)
- [ ] Threat Correlation Engine
- [ ] Remote Deployment (from mobile app)
- [ ] Push notifications (FCM)
- [ ] Community threat feed (opt-in sharing)
- [ ] Advanced dashboard (attack maps, campaign tracking)
- [ ] WAF for common platforms (WordPress, Shopify, cPanel)

**Pricing addition:**
- Mobile add-on (+$9/mo per user)
- Enterprise: $299/mo (unlimited + team access)

---

### Phase 3 — ML + Behavior (Months 7–12)

**Goal:** Anomaly detection, behavioral analysis

Deliverables:
- [ ] ML baseline modeling (normal traffic patterns per asset)
- [ ] Anomaly detection (deviation from baseline)
- [ ] Behavioral bot fingerprinting
- [ ] UEBA (User and Entity Behavior Analytics)
- [ ] Custom threat hunting queries
- [ ] SIEM integration (Splunk, Elastic, Sumo Logic)
- [ ] API for third-party integration
- [ ] iOS Mobile Agent

---

### Phase 4 — Distributed Network (Months 13–24)

**Goal:** Full ecosystem, enterprise platform

Deliverables:
- [ ] Cross-customer threat sharing (anonymized, opt-in)
- [ ] Global threat map (real-time, public)
- [ ] SKYNET Threat Exchange (community IOC sharing)
- [ ] On-premise deployment option
- [ ] Government / compliance certifications (SOC 2, ISO 27001)
- [ ] Enterprise SSO (SAML, OIDC)
- [ ] Advanced reporting + compliance dashboards (PCI-DSS, GDPR)
- [ ] Marketplace (third-party rule packs)

**Revenue Targets by Phase:**

| Phase | Target MRR |
|---|---|
| Phase 1 end | $5,000–$15,000 |
| Phase 2 end | $30,000–$80,000 |
| Phase 3 end | $100,000–$250,000 |
| Phase 4 end | $500,000+ |

---

## Implementation Priority Order

Given your priority is the **AI Rule Generation Engine**, here is the recommended build sequence:

```
Week 1–2:  Database schema (PostgreSQL)
           Basic FastAPI structure + auth

Week 3–4:  Threat Intelligence ingestion (NVD, CISA, AbuseIPDB)
           IOC storage + enrichment pipeline

Week 5–6:  AI Rule Engine v1
           - Context builder
           - LLM integration (GPT-4o)
           - Rule output + validation
           - Basic syntax checking

Week 7–8:  Rule storage + versioning
           Manual rule management API
           Basic WAF agent (NGINX + ModSecurity)

Week 9–10: Dashboard MVP
           Rule management UI
           AI rule approval workflow

Week 11–12: WAF agent telemetry
            Attack event storage
            Basic correlation

Week 13+:  Polish, billing, public beta
```

---

*SKYNET Architecture Specification v1.0*  
*Generated: September 2026*  
*Status: Ready for Implementation*
