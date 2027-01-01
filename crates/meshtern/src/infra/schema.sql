CREATE TABLE IF NOT EXISTS authority (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    epoch INTEGER NOT NULL,
    fence TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tenant (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','deleted')),
    rev INTEGER NOT NULL DEFAULT 1,
    creation TEXT NOT NULL UNIQUE,
    digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS account (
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
CREATE TABLE IF NOT EXISTS group_policy (
    tenant TEXT NOT NULL REFERENCES tenant(id),
    name TEXT NOT NULL,
    policy TEXT NOT NULL,
    PRIMARY KEY(tenant,name)
);
CREATE TABLE IF NOT EXISTS session (
    digest TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    account TEXT NOT NULL,
    expires INTEGER NOT NULL,
    method TEXT NOT NULL,
    mfa INTEGER NOT NULL,
    FOREIGN KEY(tenant,account) REFERENCES account(tenant,id)
);
CREATE TABLE IF NOT EXISTS delegation (
    tenant TEXT NOT NULL REFERENCES tenant(id),
    id TEXT NOT NULL,
    operator TEXT NOT NULL,
    scopes TEXT NOT NULL,
    expires INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(tenant,id)
);
CREATE TABLE IF NOT EXISTS provider (
    tenant TEXT PRIMARY KEY REFERENCES tenant(id),
    config TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oidc_flow (
    state TEXT PRIMARY KEY,
    tenant TEXT NOT NULL REFERENCES tenant(id),
    verifier TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS network (
    tenant TEXT NOT NULL REFERENCES tenant(id),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    PRIMARY KEY(tenant,id),
    UNIQUE(tenant,name)
);
CREATE TABLE IF NOT EXISTS pool (
    tenant TEXT NOT NULL,
    network TEXT NOT NULL,
    cidr TEXT NOT NULL,
    team TEXT NOT NULL,
    PRIMARY KEY(tenant,network,cidr),
    FOREIGN KEY(tenant,network) REFERENCES network(tenant,id)
);
CREATE TABLE IF NOT EXISTS enrollment_key (
    tenant TEXT NOT NULL,
    digest TEXT NOT NULL,
    owner TEXT NOT NULL,
    networks TEXT NOT NULL,
    kind TEXT NOT NULL,
    expires INTEGER NOT NULL,
    remaining INTEGER NOT NULL CHECK (remaining >= 0),
    manual INTEGER NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    satellite_plan TEXT,
    PRIMARY KEY(tenant,digest),
    FOREIGN KEY(tenant,owner) REFERENCES account(tenant,id)
);
CREATE TABLE IF NOT EXISTS challenge (
    nonce TEXT PRIMARY KEY,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS enrollment (
    tenant TEXT NOT NULL,
    request TEXT NOT NULL,
    credential TEXT NOT NULL,
    intent TEXT NOT NULL,
    device TEXT,
    status TEXT NOT NULL,
    PRIMARY KEY(tenant,request),
    FOREIGN KEY(tenant,credential) REFERENCES enrollment_key(tenant,digest)
);
CREATE TABLE IF NOT EXISTS device (
    tenant TEXT NOT NULL,
    id TEXT NOT NULL,
    owner TEXT NOT NULL,
    name TEXT NOT NULL,
    display_name TEXT,
    os TEXT NOT NULL,
    version TEXT NOT NULL,
    compliant INTEGER NOT NULL DEFAULT 0,
    tags TEXT NOT NULL DEFAULT '[]',
    transports TEXT NOT NULL DEFAULT '["udp","tcp"]',
    subnet_router INTEGER NOT NULL DEFAULT 0,
    rx_bps INTEGER,
    tx_bps INTEGER,
    data_key TEXT NOT NULL,
    csr TEXT NOT NULL,
    cert TEXT NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE,
    cert_not_after INTEGER,
    prev_fingerprint TEXT,
    prev_expires INTEGER,
    prev_csr TEXT,
    prev_data_key TEXT,
    client_version TEXT,
    rotate_requested INTEGER NOT NULL DEFAULT 0,
    binding INTEGER NOT NULL DEFAULT 1,
    session INTEGER NOT NULL DEFAULT 0,
    endpoint TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled','revoked','deleted')),
    PRIMARY KEY(tenant,id),
    FOREIGN KEY(tenant,owner) REFERENCES account(tenant,id),
    UNIQUE(tenant,data_key)
);
CREATE TABLE IF NOT EXISTS member (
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
CREATE TABLE IF NOT EXISTS reservation (
    tenant TEXT NOT NULL,
    network TEXT NOT NULL,
    address INTEGER NOT NULL,
    device TEXT NOT NULL,
    until_ms INTEGER NOT NULL,
    PRIMARY KEY(tenant,network,address),
    FOREIGN KEY(tenant,network) REFERENCES network(tenant,id)
);
CREATE TABLE IF NOT EXISTS resource (
    tenant TEXT NOT NULL,
    id TEXT NOT NULL,
    network TEXT NOT NULL,
    name TEXT NOT NULL,
    spec TEXT NOT NULL,
    PRIMARY KEY(tenant,id),
    UNIQUE(tenant,network,name),
    FOREIGN KEY(tenant,network) REFERENCES network(tenant,id)
);
CREATE TABLE IF NOT EXISTS rule (
    tenant TEXT NOT NULL REFERENCES tenant(id),
    id TEXT NOT NULL,
    spec TEXT NOT NULL,
    generation TEXT NOT NULL,
    PRIMARY KEY(tenant,id)
);
CREATE TABLE IF NOT EXISTS operation (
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
CREATE TABLE IF NOT EXISTS delivery (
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
    router_changes TEXT,
    PRIMARY KEY(tenant,operation,device,network),
    FOREIGN KEY(tenant,operation) REFERENCES operation(tenant,id),
    FOREIGN KEY(tenant,device) REFERENCES device(tenant,id)
);
CREATE INDEX IF NOT EXISTS outstanding ON delivery(tenant,device,network) WHERE applied IS NULL;
CREATE TABLE IF NOT EXISTS cursor (
    tenant TEXT NOT NULL,
    network TEXT NOT NULL,
    device TEXT NOT NULL,
    seq INTEGER NOT NULL,
    applied INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(tenant,network,device),
    FOREIGN KEY(tenant,device) REFERENCES device(tenant,id)
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    tenant TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    object TEXT NOT NULL,
    at_ms INTEGER NOT NULL,
    result TEXT NOT NULL DEFAULT 'ok',
    source_ip TEXT NOT NULL DEFAULT '',
    detail_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS audit_object ON audit(tenant,action,object,actor);
CREATE INDEX IF NOT EXISTS audit_feed ON audit(tenant,id);
CREATE INDEX IF NOT EXISTS audit_time ON audit(tenant,at_ms);
CREATE INDEX IF NOT EXISTS audit_action ON audit(tenant,action,at_ms);
CREATE TABLE IF NOT EXISTS rbac_role (
    tenant TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '', builtin INTEGER NOT NULL DEFAULT 0,
    permissions TEXT NOT NULL, resource_scopes TEXT NOT NULL, updated_at INTEGER NOT NULL,
    PRIMARY KEY(tenant,id), UNIQUE(tenant,name)
);
CREATE TABLE IF NOT EXISTS account_rbac (
    tenant TEXT NOT NULL, account TEXT NOT NULL, role_id TEXT NOT NULL,
    resource_scopes TEXT NOT NULL, PRIMARY KEY(tenant,account)
);
CREATE TABLE IF NOT EXISTS api_token_profile (
    tenant TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
    permissions TEXT NOT NULL, resource_scopes TEXT NOT NULL, max_ttl_secs INTEGER NOT NULL,
    created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
    PRIMARY KEY(tenant,id), UNIQUE(tenant,name)
);
CREATE TABLE IF NOT EXISTS satellite_meta (
    tenant TEXT NOT NULL, device TEXT NOT NULL, region TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '', p2p_assist INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL, wireguard_endpoint TEXT, wireguard_public_key TEXT,
    PRIMARY KEY(tenant,device)
);
CREATE TABLE IF NOT EXISTS wireguard_peer (
    tenant TEXT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    device TEXT NOT NULL,
    gateway TEXT NOT NULL,
    network TEXT NOT NULL,
    public_key TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    rotated_at INTEGER NOT NULL,
    revoked_at INTEGER,
    PRIMARY KEY (tenant, device),
    FOREIGN KEY (tenant, device) REFERENCES device(tenant, id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS mfa_challenge (
    id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    account TEXT NOT NULL,
    expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS mfa_expires ON mfa_challenge(expires);
CREATE TABLE IF NOT EXISTS settings (
    tenant TEXT PRIMARY KEY,
    public_url TEXT,
    public_grpc TEXT,
    trusted_proxies TEXT NOT NULL DEFAULT '',
    captcha_mode TEXT NOT NULL DEFAULT 'on_failure',
    captcha_threshold INTEGER NOT NULL DEFAULT 3,
    require_admin_mfa INTEGER NOT NULL DEFAULT 0,
    min_password_len INTEGER NOT NULL DEFAULT 12,
    session_ttl_hours INTEGER NOT NULL DEFAULT 24,
    default_transports TEXT NOT NULL DEFAULT '["udp","tcp"]',
    max_lease_secs INTEGER NOT NULL DEFAULT 86400,
    default_approval TEXT NOT NULL DEFAULT 'manual',
    default_language TEXT NOT NULL DEFAULT 'zh-CN',
    default_timezone TEXT NOT NULL DEFAULT 'UTC',
    max_enrollment_key_ttl_secs INTEGER NOT NULL DEFAULT 604800,
    login_rate_per_min INTEGER NOT NULL DEFAULT 20,
    audit_retention_days INTEGER NOT NULL DEFAULT 90,
    metrics_token_hash TEXT,
    auto_rotate_certs INTEGER NOT NULL DEFAULT 1,
    oidc_enabled INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS tenant_settings AFTER INSERT ON tenant BEGIN
    INSERT INTO settings(tenant,updated_at) VALUES(NEW.id,0);
END;
CREATE TABLE IF NOT EXISTS webhook (
    tenant TEXT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'generic',
    secret TEXT,
    events_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_status INTEGER,
    last_error TEXT,
    last_sent_at INTEGER,
    PRIMARY KEY (tenant, id)
);
PRAGMA user_version = 14;
