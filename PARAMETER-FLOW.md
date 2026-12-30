# Parameter Processing Decision Tree

```mermaid
graph TD
    START["acme-client-rs<br/>CLI Entry"] --> TRACE["Init tracing<br/>(RUST_LOG env)"]
    TRACE --> PARSE["Parse CLI args<br/>(clap derive)"]
    PARSE --> CFG_CHECK{"--config or<br/>ACME_CONFIG?"}
    PARSE -.-> SILENT_NOTE(["--silent (global)<br/>suppresses stdout in<br/>all command handlers"])

    %% Config loading
    CFG_CHECK -- Yes --> LOAD_CFG["Load TOML config<br/>config_mode = true"]
    CFG_CHECK -- No --> NO_CFG["config_mode = false"]
    LOAD_CFG --> MERGE["apply_config()<br/>Smart merging"]
    NO_CFG --> DISPATCH

    %% Config merge precedence
    MERGE --> PREC{"Value source?"}
    PREC -- "CommandLine" --> CLI_WINS["CLI wins<br/>(never overridden)"]
    PREC -- "EnvVariable" --> ENV_MODE{"config_mode?"}
    ENV_MODE -- Yes --> ENV_STRIP["Config overrides env<br/>+ strips non-secret env vars*"]
    ENV_MODE -- No --> ENV_OVER["Config overrides env"]
    PREC -- "DefaultValue" --> CFG_WINS["Config overrides default"]
    CLI_WINS --> DISPATCH
    ENV_STRIP --> DISPATCH
    ENV_OVER --> DISPATCH
    CFG_WINS --> DISPATCH

    %% Subcommand dispatch
    DISPATCH["Dispatch on<br/>subcommand"] --> CMD{"Command?"}

    CMD -- generate-config --> GEN_CFG["Print TOML template<br/>to stdout"]
    CMD -- show-config --> SHOW_CFG["Display effective<br/>config values"]
    CMD -- generate-key --> GEN_KEY["Generate account key<br/>--algorithm"]
    CMD -- account --> ACCT["Register/find<br/>account"]
    CMD -- order --> NEW_ORD["Create new order"]
    CMD -- get-authz --> GET_AZ["Fetch authorization"]
    CMD -- respond-challenge --> RESP_CH["Respond to challenge"]
    CMD -- serve-http-01 --> SERVE["Start HTTP-01 server"]
    CMD -- show-dns-01 --> SH_DNS["Print DNS TXT value"]
    CMD -- show-dns-persist-01 --> SH_DNSP["Print DNS-PERSIST<br/>TXT value"]
    CMD -- finalize --> FIN_CMD["Generate CSR & finalize"]
    CMD -- poll-order --> POLL_ORD["Poll order status"]
    CMD -- download-cert --> DL_CERT["Download certificate"]
    CMD -- deactivate-account --> DEACT["Deactivate account"]
    CMD -- key-rollover --> ROLL["Rollover account key"]
    CMD -- pre-authorize --> PRE_CMD["Pre-authorize domain"]
    CMD -- revoke-cert --> REVOKE["Revoke certificate"]
    CMD -- renewal-info --> REN_INFO["Get ARI renewal info"]
    CMD -- list-profiles --> LIST_PROF["Fetch directory<br/>display profiles"]
    CMD -- run --> RUN["cmd_run()<br/>Full automated flow"]

    %% Styling
    classDef success fill:#4caf50,color:white,stroke:#2e7d32
    classDef decision fill:#42a5f5,color:white,stroke:#1565c0
    classDef note fill:#78909c,color:white,stroke:#546e7f,stroke-dasharray:5 5

    class GEN_CFG,SHOW_CFG,GEN_KEY,LIST_PROF success
    class CFG_CHECK,CMD,PREC,ENV_MODE decision
    class SILENT_NOTE note
```

---

## Subcommand Detail Flows

### run (Full Automated Flow)

```mermaid
graph TD
    RUN["run"] --> VALIDATE_DOMAINS{"domains<br/>provided?"}
    VALIDATE_DOMAINS -- No --> BAIL_DOMAIN["ERROR: at least one<br/>domain required"]
    VALIDATE_DOMAINS -- Yes --> ACCT_KEY_EXISTS{"--account-key<br/>file exists?"}

    %% Account key bootstrap (preflight)
    ACCT_KEY_EXISTS -- No --> GEN_AK{"--generate-account-key-<br/>if-missing?"}
    GEN_AK -- Yes --> BOOTSTRAP_AK["Bootstrap account key<br/>(--account-key-algorithm)"]
    GEN_AK -- No --> BAIL_AK["ERROR: account key<br/>file not found"]
    BOOTSTRAP_AK --> OLD_KEY
    ACCT_KEY_EXISTS -- Yes --> OLD_KEY{"backup of the old key<br/>from an interrupted run?"}
    OLD_KEY -- "No" --> KEY_CONFLICT
    OLD_KEY -- "key fits the cert:<br/>delete the backup" --> KEY_CONFLICT
    OLD_KEY -- "backup fits the cert:<br/>restore it and keep<br/>the replaced key" --> KEY_CONFLICT
    OLD_KEY -- "cert is empty<br/>or cut off" --> CERT_EXISTS
    OLD_KEY -- "unclear + --force:<br/>rename the backup" --> KEY_CONFLICT
    OLD_KEY -- "unclear" --> BAIL_OLD_KEY["ERROR: names the backup<br/>and changes nothing"]
    KEY_CONFLICT{"--key-output exists<br/>+ not the --reuse-key file<br/>+ no --force<br/>+ not the key of the<br/>cert at --cert-output?"}
    KEY_CONFLICT -- Yes --> BAIL_KEY_CONFLICT["ERROR: would replace<br/>a private key that may be in use<br/>(use --force or --reuse-key)"]
    KEY_CONFLICT -- No --> CERT_EXISTS{"cert file<br/>exists?"}

    %% Renewal checks (only if cert exists)
    CERT_EXISTS -- No --> LOCK
    CERT_EXISTS -- Yes --> SAN_CHECK{"SANs match<br/>requested domains?"}

    %% Domain mismatch check (before ARI/days)
    SAN_CHECK -- Yes --> ARI_CHECK
    SAN_CHECK -- "parse failed" --> ARI_CHECK
    SAN_CHECK -- "No (mismatch)" --> REISSUE_FLAG{"--reissue-on-mismatch?"}
    REISSUE_FLAG -- Yes --> ACCT_STEP_REISSUE["Proceed to reissue<br/>(skip ARI/days,<br/>no replaceOrder)"]
    REISSUE_FLAG -- No --> SKIP_MISMATCH["SKIP: domain mismatch<br/>(use --reissue-on-mismatch)"]
    ACCT_STEP_REISSUE --> LOCK

    ARI_CHECK{"--ari flag?"}

    ARI_CHECK -- Yes --> ARI_QUERY["Query ACME server<br/>renewal info (RFC 9773)"]
    ARI_QUERY --> ARI_RESULT{"ARI result?"}
    ARI_RESULT -- "NOW < window.start" --> SKIP_ARI["SKIP: not yet<br/>in renewal window"]
    ARI_RESULT -- "window open" --> ARI_COMPUTE{"compute_cert_id<br/>succeeds?"}
    ARI_COMPUTE -- Yes --> ARI_SET_ID["Set ari_cert_id<br/>for replaceOrder"]
    ARI_SET_ID --> LOCK
    ARI_COMPUTE -- No --> DAYS_CHECK
    ARI_RESULT -- "ARI failed/unsupported" --> DAYS_CHECK
    ARI_CHECK -- No --> DAYS_CHECK

    %% Days-based renewal (only if ARI didn't set cert_id)
    DAYS_CHECK{"--days N?"}
    DAYS_CHECK -- Yes --> DAYS_LEFT{"remaining ><br/>threshold?"}
    DAYS_LEFT -- Yes --> SKIP_DAYS["SKIP: cert still<br/>has >N days"]
    DAYS_LEFT -- No --> LOCK
    DAYS_CHECK -- No --> LOCK

    %% Keep other runs away until both files are saved
    LOCK{"lock for --key-output<br/>held by another run?"}
    LOCK -- Yes --> BAIL_LOCK["ERROR: another run is<br/>already replacing the files"]
    LOCK -- "No, but the files changed<br/>since the first look" --> OLD_KEY
    LOCK -- "No, or locks are<br/>not supported" --> CHECK_OUT{"both outputs writable,<br/>64 KB of free space?"}
    CHECK_OUT -- No --> BAIL_OUT["ERROR: cannot write<br/>--key-output or --cert-output"]
    CHECK_OUT -- Yes --> ACCT_STEP

    %% Account + Pre-authorization
    ACCT_STEP["Step 1: Create/find<br/>account"] --> PREAUTH_CHECK{"--pre-authorize?"}
    PREAUTH_CHECK -- Yes --> PRE_AUTH["Step 2: Pre-authorize<br/>each domain (sequential loop)"]
    PRE_AUTH --> PRE_NEW_AUTHZ["new_authorization(id)<br/>per domain"]
    PRE_NEW_AUTHZ --> PRE_VALID_CHECK{"authz.status<br/>== Valid?"}
    PRE_VALID_CHECK -- Yes --> PRE_LOOP_NEXT["Skip provisioning<br/>(already valid)"]
    PRE_VALID_CHECK -- No --> PRE_CH_TYPE{"challenge<br/>type?"}
    PRE_CH_TYPE -- http-01 --> PRE_HTTP["Provision HTTP-01<br/>(--challenge-dir OR<br/>--http-port server)"]
    PRE_CH_TYPE -- dns-01 --> PRE_DNS["Provision DNS-01<br/>(dns-hook create OR manual)<br/>+ --dns-wait OR Press Enter"]
    PRE_CH_TYPE -- dns-persist-01 --> PRE_DNSP_VAL{"issuer-domain-names<br/>1-10 entries +<br/>account_url known?"}
    PRE_DNSP_VAL -- No --> BAIL_PRE_DNSP["ERROR: malformed<br/>dns-persist-01"]
    PRE_DNSP_VAL -- Yes --> PRE_DNSP["Provision DNS-PERSIST-01<br/>(hook OR manual)<br/>+ --dns-wait OR Press Enter"]
    PRE_CH_TYPE -- tls-alpn-01 --> PRE_TLS["Print instructions +<br/>Press Enter (unless --silent)"]
    PRE_HTTP --> PRE_RESPOND
    PRE_DNS --> PRE_HOOK
    PRE_DNSP --> PRE_HOOK
    PRE_TLS --> PRE_HOOK
    PRE_HOOK{"--on-challenge-ready<br/>hook?"}
    PRE_HOOK -- Yes --> PRE_RUN_HOOK["Run hook<br/>(env vars per type)"]
    PRE_HOOK -- No --> PRE_RESPOND
    PRE_RUN_HOOK --> PRE_RESPOND
    PRE_RESPOND["respond_to_challenge()"] --> PRE_POLL["Poll get_authorization()<br/>until Valid<br/>(--challenge-timeout)"]
    PRE_POLL --> PRE_POLL_RES{"poll result?"}
    PRE_POLL_RES -- "Invalid<br/>(is_challenge_failed)" --> PRE_CLEANUP_FAIL["Cleanup +<br/>ERROR (challenge failed)"]
    PRE_POLL_RES -- "timeout" --> PRE_CLEANUP_TO["Cleanup +<br/>ERROR (timeout)"]
    PRE_POLL_RES -- "Valid" --> PRE_CLEANUP_OK["Cleanup<br/>(dns hook + file + server)"]
    PRE_CLEANUP_OK --> PRE_LOOP_NEXT
    PRE_LOOP_NEXT --> PRE_LOOP_DONE{"more domains?"}
    PRE_LOOP_DONE -- Yes --> PRE_NEW_AUTHZ
    PRE_LOOP_DONE -- No --> PROF_VAL
    PREAUTH_CHECK -- No --> PROF_VAL{"--profile?"}
    PROF_VAL -- Yes --> PROF_WARN["Validate against<br/>server profiles<br/>(warn if unknown)<br/>[in order_step::place]"]
    PROF_WARN --> NEW_ORDER
    PROF_VAL -- No --> NEW_ORDER

    %% Create order
    NEW_ORDER{"ari_cert_id<br/>available?"}
    NEW_ORDER -- Yes --> REPLACE_ORD["new_order_replacing(profile)<br/>(RFC 9773)"]
    NEW_ORDER -- No --> NORMAL_ORD["new_order(profile)"]
    REPLACE_ORD --> AUTHZ_MODE
    NORMAL_ORD --> AUTHZ_MODE

    %% Parallel vs Sequential
    AUTHZ_MODE{"--dns-hook +<br/>(dns-01 | dns-persist-01)?"}
    AUTHZ_MODE -- Yes --> PARALLEL["PHASED PARALLEL<br/>DNS Authorization"]
    AUTHZ_MODE -- No --> SEQUENTIAL["SEQUENTIAL<br/>Authorization"]

    %% ===== PARALLEL DNS PATH =====
    PARALLEL --> P1["Phase 1: Fetch all authz<br/>(skip if status==Valid) +<br/>create TXT records for pending<br/>(dns-hook create)"]
    P1 --> P2_CHECK{"--dns-wait?"}
    P2_CHECK -- Yes --> P2["Phase 2: Parallel DNS<br/>propagation wait<br/>(semaphore, concurrency=5)"]
    P2 --> P3
    P2_CHECK -- No --> P3
    P3["Phase 3: on-challenge-ready<br/>hooks + respond (serial)"]
    P3 --> P4["Phase 4: Poll all authz<br/>until valid"]
    P4 --> P5["Phase 5: Cleanup ALL<br/>DNS records (dns-hook cleanup)"]
    P5 --> GEN_CSR

    %% ===== SEQUENTIAL PATH =====
    SEQUENTIAL --> SEQ_LOOP["For each authorization"]
    SEQ_LOOP --> SEQ_VALID{"authz.status<br/>== Valid?"}
    SEQ_VALID -- Yes --> SEQ_SKIP["Skip<br/>(already valid)"]
    SEQ_SKIP --> SEQ_LOOP
    SEQ_VALID -- No --> CH_TYPE{"challenge<br/>type?"}

    %% HTTP-01 (no on_challenge_ready hook, goes straight to respond)
    CH_TYPE -- http-01 --> HTTP_MODE{"--challenge-dir?"}
    HTTP_MODE -- Yes --> FILE_MODE["Write token file<br/>to directory"]
    HTTP_MODE -- No --> SERVER_MODE["Bind TCP server<br/>on --http-port"]
    FILE_MODE --> RESPOND
    SERVER_MODE --> RESPOND

    %% DNS-01 (sequential = no dns-hook, always manual)
    CH_TYPE -- dns-01 --> DNS_IP{"IP identifier?"}
    DNS_IP -- Yes --> BAIL_IP["ERROR: dns-01 not<br/>supported for IPs"]
    DNS_IP -- No --> DNS_PRINT["Print TXT record<br/>instructions"]
    DNS_PRINT --> DNS_WAIT_SEQ{"--dns-wait?"}
    DNS_WAIT_SEQ -- Yes --> POLL_DNS_SEQ["Poll DNS TXT<br/>every 5s until timeout"]
    DNS_WAIT_SEQ -- No --> ENTER_DNS["Press Enter<br/>to continue"]
    POLL_DNS_SEQ --> ON_CH_READY
    ENTER_DNS --> ON_CH_READY

    %% DNS-PERSIST-01 (sequential = no dns-hook, always manual)
    CH_TYPE -- dns-persist-01 --> DNSP_IP{"IP identifier?"}
    DNSP_IP -- Yes --> BAIL_IP2["ERROR: not supported<br/>for IPs"]
    DNSP_IP -- No --> DNSP_VALID{"issuer-domain-names<br/>1-10 entries?"}
    DNSP_VALID -- No --> BAIL_IDN["ERROR: malformed<br/>dns-persist-01"]
    DNSP_VALID -- Yes --> DNSP_PRINT["Print TXT record<br/>instructions"]
    DNSP_PRINT --> DNSP_WAIT_SEQ{"--dns-wait?"}
    DNSP_WAIT_SEQ -- Yes --> DNSP_POLL_SEQ["Poll DNS TXT<br/>every 5s until timeout"]
    DNSP_WAIT_SEQ -- No --> ENTER_DNSP["Press Enter<br/>to continue"]
    DNSP_POLL_SEQ --> ON_CH_READY
    ENTER_DNSP --> ON_CH_READY

    %% TLS-ALPN-01
    CH_TYPE -- tls-alpn-01 --> TLS_PRINT["Print instructions"]
    TLS_PRINT --> ENTER_TLS["Press Enter<br/>to continue"]
    ENTER_TLS --> ON_CH_READY_TLS{"--on-challenge-ready<br/>hook?"}
    ON_CH_READY_TLS -- Yes --> RUN_HOOK_TLS["Run hook<br/>(ACME_DOMAIN, ACME_CHALLENGE_TYPE,<br/>ACME_TOKEN, ACME_KEY_AUTH)"]
    ON_CH_READY_TLS -- No --> RESPOND
    RUN_HOOK_TLS --> RESPOND

    %% on-challenge-ready (DNS types only in sequential path)
    ON_CH_READY{"--on-challenge-ready<br/>hook?"}
    ON_CH_READY -- Yes --> RUN_HOOK["Run hook script<br/>(env vars per type)"]
    ON_CH_READY -- No --> RESPOND
    RUN_HOOK --> RESPOND

    RESPOND["respond_to_challenge()"] --> POLL_AUTH["Poll authorization<br/>until valid/invalid"]
    POLL_AUTH --> TERM_CHECK{"is_challenge_terminal()?<br/>(status == Invalid)"}
    TERM_CHECK -- Yes --> FAIL_AUTH["ERROR: challenge<br/>failed (Invalid)"]
    TERM_CHECK -- "No (Pending+error)" --> POLL_AUTH
    POLL_AUTH -- Valid --> CLEANUP_SEQ["Cleanup<br/>(file / server abort)"]
    CLEANUP_SEQ --> SEQ_LOOP
    SEQ_LOOP -- "All done" --> GEN_CSR

    %% CSR & Finalize
    GEN_CSR["Build CSR"] --> REUSE_KEY{"--reuse-key set?"}
    REUSE_KEY -- "Yes" --> LOAD_KEY["Load unencrypted PKCS#8 PEM<br/>from --reuse-key (algorithm auto-detected)"]
    REUSE_KEY -- "No" --> CSR_ALG{"--cert-key-algorithm?"}
    CSR_ALG -- ec-p256 --> EC256["ECDSA P-256"]
    CSR_ALG -- ec-p384 --> EC384["ECDSA P-384"]
    CSR_ALG -- ed25519 --> ED25519["Ed25519"]
    LOAD_KEY --> SAME_PATH
    EC256 --> SAME_PATH
    EC384 --> SAME_PATH
    ED25519 --> SAME_PATH

    %% The new key is on disk before the CA issues the certificate
    SAME_PATH{"--reuse-key path<br/>== --key-output?"}
    SAME_PATH -- "Yes" --> FINALIZE
    SAME_PATH -- "No" --> KEY_ENC{"--key-password or<br/>--key-password-file?"}
    KEY_ENC -- Yes --> ENCRYPT["Encrypt private key<br/>(scrypt + AES-256-CBC)"]
    KEY_ENC -- No --> STAGE_KEY["Write key to a<br/>temporary file"]
    ENCRYPT --> STAGE_KEY
    STAGE_KEY --> FINALIZE

    FINALIZE["finalize_order()<br/>Submit CSR"] --> POLL_FIN["Poll order until<br/>certificate URL ready"]
    FINALIZE -- "CSR refused" --> BAIL_CSR["ERROR: new key<br/>is deleted"]
    FINALIZE -- "no clear answer" --> BAIL_UNCLEAR["ERROR: no old file is changed,<br/>new key is kept, names it and the<br/>order URL (also after Ctrl-C)"]
    POLL_FIN -- "order invalid" --> BAIL_CSR
    POLL_FIN -- "error or timeout" --> BAIL_UNCLEAR
    POLL_FIN --> DOWNLOAD["Download certificate"]
    DOWNLOAD -- "error" --> BAIL_UNCLEAR

    %% Save key first, then cert (matches code order). The old key is kept as a
    %% backup until the end.
    DOWNLOAD --> CHECK_CERT{"valid certificate<br/>for the CSR key?"}
    CHECK_CERT -- "No" --> BAIL_UNCLEAR
    CHECK_CERT -- "Yes" --> STAGE_CERT{"room for the cert in<br/>a temporary file?"}
    STAGE_CERT -- "No" --> BAIL_SAVE["ERROR: old pair unchanged,<br/>names the new key and<br/>the certificate URL"]
    STAGE_CERT -- "Yes" --> SAVE_KEY["Move key to --key-output<br/>(skipped if it is the<br/>--reuse-key file)"]
    SAVE_KEY --> SAVE_CERT["Save cert to<br/>--cert-output"]
    SAVE_CERT --> UNLOCK["Release the lock"]

    %% Print cert to stdout (opt-in)
    UNLOCK --> PRINT_CERT{"--print-cert?"}
    PRINT_CERT -- Yes --> PRINT_PEM["Print PEM to stdout"]
    PRINT_PEM --> CERT_HOOK
    PRINT_CERT -- No --> CERT_HOOK

    %% Post-issue hook
    CERT_HOOK{"--on-cert-issued<br/>hook?"}
    CERT_HOOK -- Yes --> RUN_CERT_HOOK["Run hook<br/>(ACME_DOMAINS, ACME_CERT_PATH,<br/>ACME_KEY_PATH, ACME_KEY_ENCRYPTED)"]
    CERT_HOOK -- No --> DONE["SUCCESS"]
    RUN_CERT_HOOK --> DONE

    %% Styling
    classDef error fill:#f44,color:white,stroke:#d32f2f
    classDef skip fill:#ff9800,color:white,stroke:#e65100
    classDef success fill:#4caf50,color:white,stroke:#2e7d32
    classDef decision fill:#42a5f5,color:white,stroke:#1565c0

    class BAIL_DOMAIN,BAIL_AK,BAIL_OLD_KEY,BAIL_KEY_CONFLICT,BAIL_LOCK,BAIL_OUT,BAIL_CSR,BAIL_UNCLEAR,BAIL_SAVE,BAIL_IP,BAIL_IP2,BAIL_IDN,BAIL_PRE_DNSP,PRE_CLEANUP_FAIL,PRE_CLEANUP_TO,FAIL_AUTH error
    class SKIP_ARI,SKIP_DAYS,SKIP_MISMATCH,SEQ_SKIP,PRE_LOOP_NEXT skip
    class DONE success
    class VALIDATE_DOMAINS,ACCT_KEY_EXISTS,GEN_AK,LOCK,CHECK_OUT,CHECK_CERT,STAGE_CERT,OLD_KEY,KEY_CONFLICT,CERT_EXISTS,SAN_CHECK,REISSUE_FLAG,ARI_CHECK,ARI_RESULT,ARI_COMPUTE,DAYS_CHECK,DAYS_LEFT,PROF_VAL,PREAUTH_CHECK,PRE_VALID_CHECK,PRE_CH_TYPE,PRE_DNSP_VAL,PRE_HOOK,PRE_POLL_RES,PRE_LOOP_DONE,NEW_ORDER,AUTHZ_MODE,CH_TYPE,SEQ_VALID,HTTP_MODE,DNS_IP,DNS_WAIT_SEQ,DNSP_IP,DNSP_VALID,DNSP_WAIT_SEQ,ON_CH_READY,ON_CH_READY_TLS,TERM_CHECK,KEY_ENC,CERT_HOOK,REUSE_KEY,CSR_ALG,SAME_PATH,P2_CHECK,PRINT_CERT decision
```

### Configuration Commands

```mermaid
graph TD
    %% === generate-config (trivial) ===
    GC["generate-config"] --> GC_OUT["generate_template()<br/>→ print to stdout"]
    GC_OUT --> GC_DONE["DONE"]

    %% === generate-key ===
    GK["generate-key"] --> GK_ALG{"--algorithm?"}
    GK_ALG -- es256 --> GK_GEN["Generate ES256 key"]
    GK_ALG -- es384 --> GK_GEN384["Generate ES384 key"]
    GK_ALG -- es512 --> GK_GEN512["Generate ES512 key"]
    GK_ALG -- ed25519 --> GK_GENED["Generate Ed25519 key"]
    GK_ALG -- rsa2048 --> GK_GENR2["Generate RSA-2048 key"]
    GK_ALG -- rsa4096 --> GK_GENR4["Generate RSA-4096 key"]
    GK_GEN --> GK_PWD{"--account-key-password<br/>or password-file?"}
    GK_GEN384 --> GK_PWD
    GK_GEN512 --> GK_PWD
    GK_GENED --> GK_PWD
    GK_GENR2 --> GK_PWD
    GK_GENR4 --> GK_PWD
    GK_PWD -- Yes --> GK_ENC["Encrypt PEM<br/>(scrypt + AES-256-CBC)"]
    GK_PWD -- No --> GK_FORCE
    GK_ENC --> GK_FORCE{"--force?"}
    GK_FORCE -- Yes --> GK_WRITE["Write PEM to<br/>--account-key (overwrite)"]
    GK_FORCE -- No --> GK_EXISTS{"--account-key<br/>file exists?"}
    GK_EXISTS -- Yes --> GK_BAIL["ERROR: refuse to<br/>overwrite (use --force)"]
    GK_EXISTS -- No --> GK_WRITE
    GK_WRITE --> GK_FMT{"--output-format?"}
    GK_FMT -- json --> GK_JSON["JSON: command='generate-key',<br/>algorithm, path, encrypted"]
    GK_FMT -- text --> GK_TEXT["Text: 'saved to &lt;path&gt;'<br/>or '... (encrypted)'"]
    GK_JSON --> GK_DONE["DONE"]
    GK_TEXT --> GK_DONE

    classDef success fill:#4caf50,color:white,stroke:#2e7d32
    classDef decision fill:#42a5f5,color:white,stroke:#1565c0
    classDef error fill:#f44,color:white,stroke:#d32f2f
    class GC_DONE,GK_DONE success
    class GK_BAIL error
    class GK_ALG,GK_PWD,GK_FORCE,GK_EXISTS,GK_FMT decision
```

### show-config

```mermaid
graph TD
    SC["show-config"] --> SC_SILENT{"--silent?"}
    SC_SILENT -- Yes --> SC_DONE["DONE"]
    SC_SILENT -- No --> SC_FMT{"--output-format?"}

    %% JSON path
    SC_FMT -- json --> SC_J_HDR["Build JSON: header +<br/>[global] section<br/>(redact secrets unless<br/>--show-secrets)"]
    SC_J_HDR --> SC_J_V1{"--verbose?"}
    SC_J_V1 -- Yes --> SC_J_SRC1["Add source annotation<br/>per global field<br/>(cli|env|config|default)"]
    SC_J_V1 -- No --> SC_J_RUN
    SC_J_SRC1 --> SC_J_RUN{"[run] section<br/>in config?"}
    SC_J_RUN -- Yes --> SC_J_RUN_ADD["Add all [run] fields"]
    SC_J_RUN -- No --> SC_J_ACCT
    SC_J_RUN_ADD --> SC_J_V2{"--verbose?"}
    SC_J_V2 -- Yes --> SC_J_SRC2["Add source per<br/>run field"]
    SC_J_V2 -- No --> SC_J_ACCT
    SC_J_SRC2 --> SC_J_ACCT{"[account]<br/>in config?"}
    SC_J_ACCT -- Yes --> SC_J_ACCT_ADD["Add [account] fields<br/>(+ verbose sources)"]
    SC_J_ACCT -- No --> SC_PRINT
    SC_J_ACCT_ADD --> SC_PRINT["Print JSON"]

    %% Text path
    SC_FMT -- text --> SC_T_HDR["Print header<br/>(redact secrets unless<br/>--show-secrets)"]
    SC_T_HDR --> SC_T_CM{"config_mode?"}
    SC_T_CM -- Yes --> SC_T_MODE["Print config-mode note"]
    SC_T_CM -- No --> SC_T_V
    SC_T_MODE --> SC_T_V{"--verbose?"}
    SC_T_V -- Yes --> SC_T_SRC["Print source legend"]
    SC_T_V -- No --> SC_T_GLOBAL
    SC_T_SRC --> SC_T_GLOBAL["Print [global] section<br/>with source annotations"]
    SC_T_GLOBAL --> SC_T_RUN{"[run] in config?"}
    SC_T_RUN -- Yes --> SC_T_RUN_P["Print [run] fields"]
    SC_T_RUN -- No --> SC_T_NORUN{"config loaded<br/>at all?"}
    SC_T_NORUN -- No --> SC_T_DEF["Print defaults-only<br/>message"]
    SC_T_NORUN -- Yes --> SC_T_ACCT
    SC_T_RUN_P --> SC_T_ACCT{"[account]?"}
    SC_T_DEF --> SC_T_ACCT
    SC_T_ACCT -- Yes --> SC_T_ACCT_P["Print [account]"]
    SC_T_ACCT -- No --> SC_DONE["DONE"]
    SC_T_ACCT_P --> SC_DONE
    SC_PRINT --> SC_DONE

    classDef success fill:#4caf50,color:white,stroke:#2e7d32
    classDef decision fill:#42a5f5,color:white,stroke:#1565c0
    class SC_DONE success
    class SC_SILENT,SC_FMT,SC_J_V1,SC_J_V2,SC_J_RUN,SC_J_ACCT,SC_T_CM,SC_T_V,SC_T_RUN,SC_T_NORUN,SC_T_ACCT decision
```

### Account & Key Management

```mermaid
graph TD
    %% === account ===
    ACC["account"] --> ACC_CONTACT{"--contact<br/>provided?"}
    ACC_CONTACT -- Yes --> ACC_MAILTO["Build mailto: URIs"]
    ACC_CONTACT -- No --> ACC_NONE["Lookup mode<br/>(no contact)"]
    ACC_MAILTO --> ACC_EAB
    ACC_NONE --> ACC_EAB{"EAB args?"}
    ACC_EAB -- "both --eab-kid<br/>+ --eab-hmac-key" --> ACC_EAB_OK["Parse EAB<br/>(base64url decode)"]
    ACC_EAB -- "neither" --> ACC_CREATE
    ACC_EAB -- "only one" --> ACC_EAB_ERR["ERROR: both<br/>--eab-kid and<br/>--eab-hmac-key required"]
    ACC_EAB_OK --> ACC_CREATE["create_account()"]
    ACC_CREATE --> ACC_FMT{"--output-format?"}
    ACC_FMT -- json --> ACC_JSON["JSON: status,<br/>account_url"]
    ACC_FMT -- text --> ACC_TEXT["Text: status,<br/>account_url (if known)"]
    ACC_JSON --> ACC_DONE["DONE"]
    ACC_TEXT --> ACC_DONE

    %% === deactivate-account (trivial) ===
    DEACT["deactivate-account"] --> DEACT_CALL["deactivate_account()"]
    DEACT_CALL --> DEACT_FMT{"--output-format?"}
    DEACT_FMT -- json --> DEACT_JSON["JSON: status"]
    DEACT_FMT -- text --> DEACT_TEXT["Text: status"]
    DEACT_JSON --> DEACT_DONE["DONE"]
    DEACT_TEXT --> DEACT_DONE

    %% === key-rollover ===
    ROLL["key-rollover"] --> ROLL_LOAD["Load new key<br/>from --new-key"]
    ROLL_LOAD --> ROLL_URL{"account_url<br/>known?"}
    ROLL_URL -- No --> ROLL_LOOKUP["Auto-lookup account<br/>(KID signing required<br/>per RFC 8555 §7.3.5)"]
    ROLL_URL -- Yes --> ROLL_CHANGE
    ROLL_LOOKUP --> ROLL_CHANGE["key_change()"]
    ROLL_CHANGE --> ROLL_FMT{"--output-format?"}
    ROLL_FMT -- json --> ROLL_JSON["JSON: new_key path"]
    ROLL_FMT -- text --> ROLL_TEXT["Text: success +<br/>new key path"]
    ROLL_JSON --> ROLL_DONE["DONE"]
    ROLL_TEXT --> ROLL_DONE

    classDef success fill:#4caf50,color:white,stroke:#2e7d32
    classDef decision fill:#42a5f5,color:white,stroke:#1565c0
    classDef error fill:#f44,color:white,stroke:#d32f2f
    class ACC_DONE,DEACT_DONE,ROLL_DONE success
    class ACC_EAB_ERR error
    class ACC_CONTACT,ACC_EAB,ACC_FMT,DEACT_FMT,ROLL_URL,ROLL_FMT decision
```

### Order Lifecycle Commands

```mermaid
graph TD
    %% === order ===
    ORD["order"] --> ORD_IDS["Build identifiers<br/>from domains (positional)"]
    ORD_IDS --> ORD_PROF{"--profile?"}
    ORD_PROF -- Yes --> ORD_PROF_VAL["Validate against<br/>server profiles<br/>(warn if unknown)"]
    ORD_PROF -- No --> ORD_CALL
    ORD_PROF_VAL --> ORD_CALL["new_order(profile)"]
    ORD_CALL --> ORD_FMT{"--output-format?"}
    ORD_FMT -- json --> ORD_JSON["JSON: order_url,<br/>status, finalize_url,<br/>authorizations[],<br/>profile"]
    ORD_FMT -- text --> ORD_TEXT["Text: order_url,<br/>status, finalize_url,<br/>authz list, profile"]
    ORD_JSON --> ORD_DONE["DONE"]
    ORD_TEXT --> ORD_DONE

    %% === get-authz ===
    GAZ["get-authz"] --> GAZ_CALL["get_authorization(url)"]
    GAZ_CALL --> GAZ_FMT{"--output-format?"}
    GAZ_FMT -- json --> GAZ_JSON["JSON: identifier,<br/>type, status,<br/>challenges[]"]
    GAZ_FMT -- text --> GAZ_TEXT["Text: identifier, status<br/>+ per challenge:<br/>type, status, url, token"]
    GAZ_JSON --> GAZ_DONE["DONE"]
    GAZ_TEXT --> GAZ_DONE

    %% === respond-challenge (trivial) ===
    RC["respond-challenge"] --> RC_CALL["respond_to_challenge(url)"]
    RC_CALL --> RC_FMT{"--output-format?"}
    RC_FMT -- json --> RC_JSON["JSON: status"]
    RC_FMT -- text --> RC_TEXT["Text: status"]
    RC_JSON --> RC_DONE["DONE"]
    RC_TEXT --> RC_DONE

    %% === finalize ===
    FIN["finalize"] --> FIN_ALG{"--cert-key-algorithm?"}
    FIN_ALG -- ec-p256 --> FIN_CSR["Generate P-256 key + CSR"]
    FIN_ALG -- ec-p384 --> FIN_CSR2["Generate P-384 key + CSR"]
    FIN_ALG -- ed25519 --> FIN_CSR3["Generate Ed25519 key + CSR"]
    FIN_CSR --> FIN_CALL
    FIN_CSR2 --> FIN_CALL
    FIN_CSR3 --> FIN_CALL["finalize_order()<br/>+ poll until ready<br/>+ download cert"]
    FIN_CALL --> FIN_PWD{"--key-password OR<br/>--key-password-file?"}
    FIN_PWD -- Yes --> FIN_ENC["Encrypt PEM<br/>(scrypt + AES-256-CBC)"]
    FIN_PWD -- No --> FIN_KEY_WRITE
    FIN_ENC --> FIN_KEY_WRITE["Write private key<br/>to --key-output<br/>(force-aware)"]
    FIN_KEY_WRITE --> FIN_FMT{"--output-format?"}
    FIN_FMT -- json --> FIN_JSON["JSON: status,<br/>certificate_url,<br/>key_path,<br/>key_encrypted"]
    FIN_FMT -- text --> FIN_TEXT["Text: status,<br/>certificate_url,<br/>'Private key saved to<br/>&lt;path&gt;' (or '... (encrypted)')"]
    FIN_JSON --> FIN_DONE["DONE"]
    FIN_TEXT --> FIN_DONE

    %% === poll-order (trivial) ===
    PO["poll-order"] --> PO_CALL["poll_order(url)"]
    PO_CALL --> PO_FMT{"--output-format?"}
    PO_FMT -- json --> PO_JSON["JSON: status,<br/>certificate_url"]
    PO_FMT -- text --> PO_TEXT["Text: status,<br/>certificate_url"]
    PO_JSON --> PO_DONE["DONE"]
    PO_TEXT --> PO_DONE

    %% === download-cert ===
    DC["download-cert"] --> DC_CALL["download_certificate(url)"]
    DC_CALL --> DC_WRITE["Write cert to<br/>--cert-output"]
    DC_WRITE --> DC_FMT{"--output-format?"}
    DC_FMT -- json --> DC_JSON["JSON: path"]
    DC_FMT -- text --> DC_TEXT["Text: saved to path"]
    DC_JSON --> DC_DONE["DONE"]
    DC_TEXT --> DC_DONE

    classDef success fill:#4caf50,color:white,stroke:#2e7d32
    classDef decision fill:#42a5f5,color:white,stroke:#1565c0
    class ORD_DONE,GAZ_DONE,RC_DONE,FIN_DONE,PO_DONE,DC_DONE success
    class ORD_FMT,ORD_PROF,GAZ_FMT,RC_FMT,FIN_ALG,FIN_PWD,FIN_FMT,PO_FMT,DC_FMT decision
```

### Challenge Helper Commands

```mermaid
graph TD
    %% === serve-http-01 ===
    SH["serve-http-01"] --> SH_LOAD["Load account key"]
    SH_LOAD --> SH_MODE{"--challenge-dir?"}

    SH_MODE -- Yes --> SH_FILE["Write token file<br/>to directory"]
    SH_FILE --> SH_FILE_FMT{"--output-format?"}
    SH_FILE_FMT -- json --> SH_FILE_JSON["JSON: mode, path"]
    SH_FILE_FMT -- text --> SH_FILE_TEXT["Text: path"]
    SH_FILE_JSON --> SH_SILENT{"--silent?"}
    SH_FILE_TEXT --> SH_SILENT
    SH_SILENT -- Yes --> SH_CTRLC["Wait for ctrl_c<br/>(non-interactive)"]
    SH_SILENT -- No --> SH_ENTER["Press Enter<br/>to clean up (stdin)"]
    SH_CTRLC --> SH_CLEANUP
    SH_ENTER --> SH_CLEANUP["Cleanup<br/>challenge file"]
    SH_CLEANUP --> SH_DONE["DONE"]

    SH_MODE -- No --> SH_SERVER["Start HTTP server<br/>on --http-port"]
    SH_SERVER --> SH_SERVE["Serve challenge<br/>response (blocking)"]
    SH_SERVE --> SH_DONE

    %% === show-dns-01 ===
    SD["show-dns-01"] --> SD_LOAD["Load account key"]
    SD_LOAD --> SD_FMT{"--output-format?"}
    SD_FMT -- json --> SD_JSON["JSON: domain,<br/>record_name,<br/>type=TXT,<br/>record_value"]
    SD_FMT -- text --> SD_TEXT["print_instructions()<br/>(record name + value)"]
    SD_JSON --> SD_DONE["DONE"]
    SD_TEXT --> SD_DONE

    %% === show-dns-persist-01 ===
    SDP["show-dns-persist-01"] --> SDP_URL{"account_url<br/>known?"}
    SDP_URL -- No --> SDP_LOOKUP["Auto-lookup account"]
    SDP_URL -- Yes --> SDP_COMPUTE
    SDP_LOOKUP --> SDP_COMPUTE["Compute TXT value<br/>(issuer, account_uri,<br/>--persist-policy,<br/>--persist-until)"]
    SDP_COMPUTE --> SDP_FMT{"--output-format?"}
    SDP_FMT -- json --> SDP_JSON["JSON: domain,<br/>record_name,<br/>record_type='TXT',<br/>record_value,<br/>issuer_domain_name,<br/>account_uri,<br/>persist_policy,<br/>persist_until"]
    SDP_FMT -- text --> SDP_TEXT["print_instructions()"]
    SDP_JSON --> SDP_DONE["DONE"]
    SDP_TEXT --> SDP_DONE

    classDef success fill:#4caf50,color:white,stroke:#2e7d32
    classDef decision fill:#42a5f5,color:white,stroke:#1565c0
    class SH_DONE,SD_DONE,SDP_DONE success
    class SH_MODE,SH_FILE_FMT,SH_SILENT,SD_FMT,SDP_URL,SDP_FMT decision
```

### Certificate Operations

```mermaid
graph TD
    %% === revoke-cert ===
    RV["revoke-cert"] --> RV_READ{"file has a valid<br/>certificate?"}
    RV_READ -- No --> RV_BAIL["ERROR: CA not contacted"]
    RV_READ -- "Yes: use the first one" --> RV_URL{"account_url<br/>known?"}
    RV_URL -- No --> RV_LOOKUP["Auto-lookup account<br/>(KID signing required<br/>per RFC 8555 §7.6)"]
    RV_URL -- Yes --> RV_CALL
    RV_LOOKUP --> RV_CALL["revoke_certificate()<br/>(optional --reason code)"]
    RV_CALL --> RV_FMT{"--output-format?"}
    RV_FMT -- json --> RV_JSON["JSON: command='revoke-cert',<br/>path, reason"]
    RV_FMT -- text --> RV_TEXT["Text: revoked"]
    RV_JSON --> RV_DONE["DONE"]
    RV_TEXT --> RV_DONE

    %% === pre-authorize ===
    PA["pre-authorize"] --> PA_URL{"account_url<br/>known?"}
    PA_URL -- No --> PA_LOOKUP["Auto-lookup account<br/>(KID signing required)"]
    PA_URL -- Yes --> PA_CALL
    PA_LOOKUP --> PA_CALL["new_authorization(domain)"]
    PA_CALL --> PA_FMT{"--output-format?"}
    PA_FMT -- json --> PA_JSON["JSON: identifier, status,<br/>authz_url, ALL challenges[]"]
    PA_FMT -- text --> PA_TEXT["Print authz info"]
    PA_JSON --> PA_DONE["DONE"]
    PA_TEXT --> PA_LOOP["For each challenge"]
    PA_LOOP --> PA_MATCH{"type ==<br/>--challenge-type?"}
    PA_MATCH -- Yes --> PA_SHOW["Print challenge<br/>URL, status, token,<br/>key_authorization"]
    PA_MATCH -- No --> PA_SKIP["Skip"]
    PA_SHOW --> PA_DONE["DONE"]
    PA_SKIP --> PA_LOOP

    %% === renewal-info ===
    RI["renewal-info"] --> RI_READ["Read cert PEM → DER"]
    RI_READ --> RI_CID["compute_cert_id()"]
    RI_CID --> RI_CALL["get_renewal_info()<br/>(unauthenticated GET<br/>per RFC 9773 §4.1)"]
    RI_CALL --> RI_FMT{"--output-format?"}

    RI_FMT -- json --> RI_JSON["JSON: command='renewal-info',<br/>cert_id,<br/>window.start/end,<br/>explanation_url,<br/>retry_after"]
    RI_JSON --> RI_DONE["DONE"]

    RI_FMT -- text --> RI_PRINT["Print cert_id +<br/>window start/end"]
    RI_PRINT --> RI_PARSE_END{"parse end time?"}
    RI_PARSE_END -- "now >= end" --> RI_OVERDUE["Status: renewal<br/>overdue"]
    RI_PARSE_END -- "now < end" --> RI_PARSE_START{"parse start<br/>time?"}
    RI_PARSE_END -- "parse fail" --> RI_RETRY
    RI_PARSE_START -- "now >= start" --> RI_RECO["Status: renewal<br/>recommended"]
    RI_PARSE_START -- "now < start" --> RI_WAIT["Status: not yet due<br/>(N days until window)"]
    RI_PARSE_START -- "parse fail" --> RI_RETRY
    RI_OVERDUE --> RI_RETRY{"retry_after?"}
    RI_RECO --> RI_RETRY
    RI_WAIT --> RI_RETRY
    RI_RETRY -- Yes --> RI_RETRY_PRINT["Print Retry-After"]
    RI_RETRY -- No --> RI_DONE
    RI_RETRY_PRINT --> RI_DONE

    classDef success fill:#4caf50,color:white,stroke:#2e7d32
    classDef decision fill:#42a5f5,color:white,stroke:#1565c0
    classDef error fill:#f44,color:white,stroke:#d32f2f
    classDef skip fill:#ff9800,color:white,stroke:#e65100
    class RV_DONE,PA_DONE,RI_DONE success
    class RV_BAIL,RI_OVERDUE error
    class RI_WAIT skip
    class RV_READ,RV_URL,RV_FMT,PA_URL,PA_FMT,PA_MATCH,RI_FMT,RI_PARSE_END,RI_PARSE_START,RI_RETRY decision
```

## Legend

- **Blue** — decision points
- **Red** — error/bail states
- **Orange** — skip (renewal not needed)
- **Green** — success/completion

## Key Flows

### Common Patterns

- **Output format branching**: Every command except `generate-config` checks `--output-format` (json/text) and formats output accordingly. JSON mode prints machine-readable objects; text mode prints human-friendly messages.
- **Account auto-lookup**: Four commands (`show-dns-persist-01`, `key-rollover`, `revoke-cert`, `pre-authorize`) need an account URL for KID-based JWS signing. If `--account-url` is not provided, they automatically call `create_account(None, true, None)` to look up/register the account. (`renewal-info` does **not** auto-lookup — RFC 9773 ARI is an unauthenticated GET that does not require an account.)
- **Silent mode**: The global `--silent` flag suppresses all stdout output across every command handler. Two patterns are used: **early-return** (`show-config` and `generate-config` skip entirely) and **output gating** (all other commands perform their work but skip print statements). Side effects (file writes, ACME API calls, hooks) still execute normally.

### Run Flow Details

1. **Config precedence**:
   - **Without `--config` / `ACME_CONFIG`** (legacy mode): CLI > env > defaults.
   - **With `--config` / `ACME_CONFIG`** (config mode): CLI > config file > defaults. Non-secret env vars (`ACME_DIRECTORY_URL`, `ACME_ACCOUNT_KEY_FILE`, `ACME_ACCOUNT_URL`, `ACME_OUTPUT_FORMAT`, `ACME_INSECURE`, `ACME_CONNECT_TIMEOUT`, `ACME_ALLOW_PRIVATE_NETWORK`, `ACME_UNSAFE_HOOKS`, `ACME_DNS_CHECK_MODE`, `ACME_DNS_CHECK_DNSSEC`, `ACME_PROFILE`) are actively stripped so the config file is the single source of truth. `ACME_INSECURE` is included in this strip set (fail-closed): set `insecure = true` in the config file or pass `--insecure` on the CLI explicitly. Secret env vars (`ACME_KEY_PASSWORD_FILE`, `ACME_ACCOUNT_KEY_PASSWORD`, `ACME_ACCOUNT_KEY_PASSWORD_FILE`, `ACME_NEW_KEY_PASSWORD`, `ACME_NEW_KEY_PASSWORD_FILE`, `ACME_EAB_KID`, `ACME_EAB_HMAC_KEY`) are still honored as a fallback when not set in the config file.
   - **CWD detection**: When `acme-client-rs.toml` exists in the current directory but neither `--config` nor `ACME_CONFIG` is set, the tool emits an info-level log suggesting the user pass `--config acme-client-rs.toml`. The file is **not** auto-loaded — config mode is explicit.
2. **Renewal gate**: Both ARI and days checks are gated by `cert_output.exists()`. Before ARI/days, a **domain mismatch check** compares the existing cert's SANs against the requested domains. If they differ and `--reissue-on-mismatch` is set, ARI/days are bypassed entirely (reissuance, no `ari_cert_id`). If they differ without the flag, the tool skips with a warning. ARI (RFC 9773) checked first; if ARI succeeds and sets `ari_cert_id`, the days check is **skipped entirely**. Days check is a fallback when ARI is not used, fails, or is unsupported.
3. **Authorization path split**: `--dns-hook` + DNS challenge type triggers **phased parallel** (5 phases with concurrent propagation checks); everything else goes **sequential**. Sequential DNS paths are always manual (no hook) — hook-based DNS always takes the parallel path.
4. **Parallel phase 2 is conditional**: DNS propagation wait (phase 2) only runs if `--dns-wait` is set. Without it, phase 1 goes directly to phase 3.
5. **Challenge terminal logic**: Only `status == Invalid` is terminal; `Pending` with an error field keeps polling (allows step-ca retry).
6. **on-challenge-ready hook**: Called for dns-01, dns-persist-01, and tls-alpn-01 only. **NOT called for http-01** in any code path.
7. **"Press Enter" prompt**: Only shown when there is no `--dns-hook` AND no `--dns-wait` (interactive manual setup).
8. **Save order**: The private key (encrypted or not) is written to a temporary file before the CSR is sent, so the CA never issues a certificate whose key cannot be saved. Once the CSR is sent, the file is deleted only if the CA clearly refuses the CSR or the order becomes invalid. After the download, the key is put in place first, then the certificate file.
9. **Lock**: one lock per `--key-output` path. `run` first looks at the files without a lock, so a run that finds no renewal due never needs it. It takes the lock before it contacts the CA for an account or an order, and looks again if another run has changed the files. It releases the lock after both files are saved, before `--on-cert-issued`.

## Secrets Allowed from Env in Config Mode

- `--key-password-file` (`ACME_KEY_PASSWORD_FILE`)
- `--account-key-password` (`ACME_ACCOUNT_KEY_PASSWORD`)
- `--account-key-password-file` (`ACME_ACCOUNT_KEY_PASSWORD_FILE`)
- `--new-key-password` (`ACME_NEW_KEY_PASSWORD`)
- `--new-key-password-file` (`ACME_NEW_KEY_PASSWORD_FILE`)
- `--eab-kid` (`ACME_EAB_KID`)
- `--eab-hmac-key` (`ACME_EAB_HMAC_KEY`)

`--insecure` (`ACME_INSECURE`) is NOT in this list: it is fail-closed in
config mode. Set `insecure = true` in the config file or pass `--insecure`
on the CLI explicitly.
