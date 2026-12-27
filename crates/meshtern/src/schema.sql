PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
CREATE TABLE authority (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    epoch INTEGER NOT NULL,
    fence TEXT NOT NULL
);
CREATE TABLE tenant (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','deleted')),
    rev INTEGER NOT NULL DEFAULT 1,
    creation TEXT NOT NULL UNIQUE,
    digest TEXT NOT NULL
);
CREATE TABLE account (
    tenant TEXT NOT NULL REFERENCES tenant(id),
    id TEXT NOT NULL,
    login TEXT NOT NULL,
    password TEXT,
    role TEXT NOT NULL,
    groups_json TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    issuer TEXT,
    subject TEXT,
    totp TEXT,
    totp_step INTEGER NOT NULL DEFAULT -1,
    active INTEGER NOT NULL DEFAULT 1,
    expires INTEGER,
    PRIMARY KEY(tenant,id),
    UNIQUE(tenant,login),
    UNIQUE(tenant,issuer,subject)
);
CREATE TABLE group_policy (
    tenant TEXT NOT NULL REFERENCES tenant(id),
    name TEXT NOT NULL,
    policy TEXT NOT NULL,
    PRIMARY KEY(tenant,name)
);
CREATE TABLE session (
    digest TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    account TEXT NOT NULL,
    expires INTEGER NOT NULL,
    method TEXT NOT NULL,
    mfa INTEGER NOT NULL,
    FOREIGN KEY(tenant,account) REFERENCES account(tenant,id)
);
CREATE TABLE delegation (
    tenant TEXT NOT NULL REFERENCES tenant(id),
    id TEXT NOT NULL,
    operator TEXT NOT NULL,
    scopes TEXT NOT NULL,
    expires INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(tenant,id)
);
CREATE TABLE provider (
    tenant TEXT PRIMARY KEY REFERENCES tenant(id),
    config TEXT NOT NULL
);
CREATE TABLE oidc_flow (
    state TEXT PRIMARY KEY,
    tenant TEXT NOT NULL REFERENCES tenant(id),
    verifier TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires INTEGER NOT NULL
);
CREATE TABLE network (
    tenant TEXT NOT NULL REFERENCES tenant(id),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    PRIMARY KEY(tenant,id),
    UNIQUE(tenant,name)
);
CREATE TABLE pool (
    tenant TEXT NOT NULL,
    network TEXT NOT NULL,
    cidr TEXT NOT NULL,
    team TEXT NOT NULL,
    PRIMARY KEY(tenant,network,cidr),
    FOREIGN KEY(tenant,network) REFERENCES network(tenant,id)
);
CREATE TABLE enrollment_key (
    tenant TEXT NOT NULL,
    digest TEXT NOT NULL,
    owner TEXT NOT NULL,
    networks TEXT NOT NULL,
    kind TEXT NOT NULL,
    expires INTEGER NOT NULL,
    remaining INTEGER NOT NULL CHECK (remaining >= 0),
    manual INTEGER NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(tenant,digest),
    FOREIGN KEY(tenant,owner) REFERENCES account(tenant,id)
);
CREATE TABLE challenge (
    nonce TEXT PRIMARY KEY,
    expires INTEGER NOT NULL
);
CREATE TABLE enrollment (
    tenant TEXT NOT NULL,
    request TEXT NOT NULL,
    credential TEXT NOT NULL,
    intent TEXT NOT NULL,
    device TEXT,
    status TEXT NOT NULL,
    PRIMARY KEY(tenant,request),
    FOREIGN KEY(tenant,credential) REFERENCES enrollment_key(tenant,digest)
);
CREATE TABLE device (
    tenant TEXT NOT NULL,
    id TEXT NOT NULL,
    owner TEXT NOT NULL,
    name TEXT NOT NULL,
    os TEXT NOT NULL,
    version TEXT NOT NULL,
    compliant INTEGER NOT NULL DEFAULT 0,
    tags TEXT NOT NULL DEFAULT '[]',
    transports TEXT NOT NULL DEFAULT '["udp","tcp","wss"]',
    data_key TEXT NOT NULL,
    csr TEXT NOT NULL,
    cert TEXT NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE,
    binding INTEGER NOT NULL DEFAULT 1,
    session INTEGER NOT NULL DEFAULT 0,
    endpoint TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled','revoked','deleted')),
    PRIMARY KEY(tenant,id),
    FOREIGN KEY(tenant,owner) REFERENCES account(tenant,id),
    UNIQUE(tenant,data_key)
);
CREATE TABLE member (
    tenant TEXT NOT NULL,
    network TEXT NOT NULL,
    device TEXT NOT NULL,
    id TEXT NOT NULL,
    address INTEGER NOT NULL,
    PRIMARY KEY(tenant,network,device),
    UNIQUE(tenant,network,address),
    FOREIGN KEY(tenant,network) REFERENCES network(tenant,id),
    FOREIGN KEY(tenant,device) REFERENCES device(tenant,id)
);
CREATE TABLE reservation (
    tenant TEXT NOT NULL,
    network TEXT NOT NULL,
    address INTEGER NOT NULL,
    device TEXT NOT NULL,
    until_ms INTEGER NOT NULL,
    PRIMARY KEY(tenant,network,address),
    FOREIGN KEY(tenant,network) REFERENCES network(tenant,id)
);
CREATE TABLE resource (
    tenant TEXT NOT NULL,
    id TEXT NOT NULL,
    network TEXT NOT NULL,
    name TEXT NOT NULL,
    spec TEXT NOT NULL,
    PRIMARY KEY(tenant,id),
    UNIQUE(tenant,network,name),
    FOREIGN KEY(tenant,network) REFERENCES network(tenant,id)
);
CREATE TABLE rule (
    tenant TEXT NOT NULL REFERENCES tenant(id),
    id TEXT NOT NULL,
    spec TEXT NOT NULL,
    generation TEXT NOT NULL,
    PRIMARY KEY(tenant,id)
);
CREATE TABLE operation (
    tenant TEXT NOT NULL REFERENCES tenant(id),
    id TEXT NOT NULL,
    actor TEXT NOT NULL,
    idem TEXT NOT NULL,
    digest TEXT NOT NULL,
    rev INTEGER NOT NULL,
    accepted INTEGER NOT NULL,
    PRIMARY KEY(tenant,id),
    UNIQUE(tenant,actor,idem)
);
CREATE TABLE delivery (
    tenant TEXT NOT NULL,
    operation TEXT NOT NULL,
    device TEXT NOT NULL,
    network TEXT NOT NULL,
    epoch INTEGER,
    binding INTEGER,
    session INTEGER,
    seq INTEGER,
    applied INTEGER,
    reason TEXT,
    lease_not_after INTEGER,
    PRIMARY KEY(tenant,operation,device,network),
    FOREIGN KEY(tenant,operation) REFERENCES operation(tenant,id),
    FOREIGN KEY(tenant,device) REFERENCES device(tenant,id)
);
CREATE INDEX outstanding ON delivery(tenant,device,network) WHERE applied IS NULL;
CREATE TABLE cursor (
    tenant TEXT NOT NULL,
    network TEXT NOT NULL,
    device TEXT NOT NULL,
    seq INTEGER NOT NULL,
    applied INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(tenant,network,device),
    FOREIGN KEY(tenant,device) REFERENCES device(tenant,id)
);
CREATE TABLE audit (
    id INTEGER PRIMARY KEY,
    tenant TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    object TEXT NOT NULL,
    at_ms INTEGER NOT NULL
);
CREATE INDEX audit_object ON audit(tenant,action,object,actor);
CREATE INDEX audit_feed ON audit(tenant,id);
PRAGMA user_version = 4;
