//! An embedding's tool extension and usage hook: the extension's tools are
//! listed after the server's to the callers it picks and get the mailbox a
//! call names, its paragraph ends the instructions, and its check runs
//! before every tool call, ahead of the usage hook, which also decides
//! whether a message is sent, can lower a mailbox's outbox ceilings and hears
//! how each call it allowed ended.
//! Runs in process on SQLite, without network access: the mailboxes use an
//! IMAP preset this server no longer offers, so a server tool that ran
//! fails with a recognisable error.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test helpers should fail loudly"
)]

mod bucket;
mod imap;
#[path = "common/mcp_request.rs"]
mod mcp_request;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use postkeep::app::{self, AppConfig, Extensions};
use postkeep::mailbox::{Criteria, Cutoff, id::imap_id, selection::SearchSelection};
use postkeep::tools::{
    ExtensionCall, GET_MAILBOX_CAPABILITIES, SkillDocument, ToolExtension, ToolFuture,
    WebhookProblem, WebhookProblemKind,
};
use postkeep_auth::{
    AuthConfig, AuthState, Authenticated, BearerRequest, CallEnd, CeilingsFuture, Changes,
    CheckFuture, CredentialVerifier, HoldFuture, Outbox, OutboxCeilings, PrincipalResolver,
    Refusal, Resolution, ResolveFuture, Sending, ToolCall, ToolErrorCode, UnreadableRules,
    UsageHook, VerifyFuture,
};
use postkeep_mail::{ImapServer, ImapServers, MailConfig};
use postkeep_store::{
    AccountId, MasterKey, NewFilterRule, OutboxLimitChange, Provider, Store, WebhookSettings,
};
use rmcp::ErrorData;
use rmcp::model::{CallToolResult, JsonObject, Tool, ToolAnnotations};
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

use imap::{ACCEPT, Mutations, scripted_mail};

#[path = "common/tool_list.rs"]
mod tool_list;

const HOST: &str = "mail.example.com";
const EXTRA_SKILL: &str =
    "---\nname: \"follow-up\"\ndescription: \"Draft a follow-up.\"\n---\n\n# Follow up\n";
const UNKNOWN: &str = "unknown mailbox: pass the id or address of a mailbox this connection can \
use, or leave mailbox out to use the default one";
/// What a server tool that opened a mailbox fails with.
const OPENED: &str = "this account's mail provider is no longer offered by this server";
const PARAGRAPH: &str = "Account tools: get_account reports the plan.";
const OVER_LIMIT: &str = "this workspace made too many calls this minute; reading still works";
const NO_SENDS_LEFT: &str = "a@example.com sent all the messages its plan allows today";
const NO_DELETING: &str = "Apps can't delete mail here.";
const IN_DOUBT: &str = "Apps can't delete mail here. This mailbox doesn't show which of its \
    folders are the trash and spam, so mail can be moved only to the inbox or the archive.";
const DAY: i64 = 24 * 60 * 60;

struct AcceptAll;

impl CredentialVerifier for AcceptAll {
    fn verify<'a>(
        &'a self,
        _server: &'a ImapServer,
        _email: &'a str,
        _password: &'a SecretString,
    ) -> VerifyFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

/// `workspace-key` may use A (the default) and B; `other-key` only A;
/// `search-key` only D, on a scripted mail server; `multi-key` may use
/// A and E, which are in different tenants.
struct Keys {
    a: AccountId,
    b: AccountId,
    d: AccountId,
    e: AccountId,
}

impl PrincipalResolver for Keys {
    fn resolve<'a>(
        &'a self,
        _state: &'a AuthState,
        token: &'a str,
        _request: BearerRequest<'a>,
    ) -> ResolveFuture<'a> {
        Box::pin(async move {
            let caller = |principal: &str| {
                Authenticated::for_account(self.a.clone(), "agent".to_owned(), "mail".to_owned())
                    .with_tenant("tenant-a")
                    .with_principal(principal)
            };
            Ok(match token {
                "workspace-key" => {
                    Resolution::Authenticated(caller("key:1").with_mailboxes([self.b.clone()]))
                }
                "multi-key" => {
                    let a = caller("key:1");
                    let e = Authenticated::for_account(
                        self.e.clone(),
                        "agent".to_owned(),
                        "mail".to_owned(),
                    )
                    .with_tenant("tenant-b")
                    .with_principal("key:2");
                    Resolution::Authenticated(a.clone().with_tenancies(vec![a, e]))
                }
                "other-key" => Resolution::Authenticated(caller("other")),
                "other-app" => {
                    let mut caller = caller("key:1");
                    "another-app".clone_into(&mut caller.client_id);
                    Resolution::Authenticated(caller)
                }
                "search-key" => Resolution::Authenticated(
                    Authenticated::for_account(
                        self.d.clone(),
                        "agent".to_owned(),
                        "mail".to_owned(),
                    )
                    .with_tenant("tenant-a"),
                ),
                _ => Resolution::Refused("unknown key"),
            })
        })
    }

    fn selects_mailboxes(&self) -> bool {
        true
    }
}

/// Lists two account tools to `key:1`, plus one named like a server tool,
/// and records every check and call.
#[derive(Default)]
struct AccountTools {
    log: Mutex<Vec<String>>,
    callers: Mutex<Vec<(String, String)>>,
    hide_capabilities: AtomicBool,
}

impl AccountTools {
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }

    fn record(
        &self,
        kind: &str,
        name: &str,
        mailbox: Option<&AccountId>,
        arguments: Option<&JsonObject>,
        caller: &Authenticated,
    ) {
        self.callers
            .lock()
            .unwrap()
            .push((caller.tenant.clone(), caller.principal.clone()));
        let mut keys: Vec<&str> = arguments
            .map(|arguments| arguments.keys().map(String::as_str).collect())
            .unwrap_or_default();
        keys.sort_unstable();
        let mailbox = mailbox.map_or("-", |mailbox| mailbox.0.as_str());
        self.push(format!("{kind} {name} {mailbox} [{}]", keys.join(",")));
    }

    fn push(&self, entry: String) {
        self.log.lock().unwrap().push(entry);
    }
}

fn tool(name: &'static str, schema: Value, read_only: bool) -> Tool {
    let Value::Object(schema) = schema else {
        panic!("a schema is an object");
    };
    Tool::new(name, "An account tool.", Arc::new(schema))
        .annotate(ToolAnnotations::new().read_only(read_only))
}

impl ToolExtension for AccountTools {
    fn tools(&self, caller: &Authenticated) -> Vec<Tool> {
        if !matches!(caller.principal.as_str(), "key:1" | "key:2") {
            return Vec::new();
        }
        let mut disconnect = tool(
            "disconnect_mailbox",
            json!({
                "type": "object",
                "$defs": {
                    "choice": { "enum": [2.5, 1, "one"] },
                    "loop": { "$ref": "#/$defs/loop" }
                },
                "properties": {
                    "mailbox": { "type": "string", "description": "The mailbox to disconnect." },
                    "details": {
                        "type": "object",
                        "properties": {
                            "choice": { "anyOf": [{ "$ref": "#/$defs/choice" }, { "const": null }], "default": null },
                            "count": { "allOf": [{ "type": ["number", "string"] }, { "type": "integer", "minimum": 1 }] },
                            "forbidden": false,
                            "unconstrained": true,
                            "recursive": { "$ref": "#/$defs/loop" }
                        },
                        "dependentSchemas": {
                            "count": { "properties": { "confirmed": { "const": true } } }
                        },
                        "examples": [{ "properties": { "not_a_schema": {} } }]
                    }
                },
                "required": ["mailbox"]
            }),
            false,
        );
        disconnect.title = Some("Disconnect mailbox".into());
        disconnect.annotations.get_or_insert_default().title = Some("Not the display title".into());
        let mut account = tool("get_account", json!({ "type": "object" }), true);
        if caller.client_id == "another-app" {
            account.title = Some("  ".into());
            account.annotations.get_or_insert_default().title = Some("Get account".into());
        }
        let mut tools = vec![
            account,
            disconnect,
            tool("list_folders", json!({ "type": "object" }), false),
        ];
        if self.hide_capabilities.load(Ordering::Relaxed) {
            tools.push(tool(
                GET_MAILBOX_CAPABILITIES,
                json!({ "type": "object" }),
                true,
            ));
        }
        tools
    }

    fn webhook_problem(&self, problem: WebhookProblem<'_>) -> Option<String> {
        matches!(
            problem.kind,
            WebhookProblemKind::Rules(UnreadableRules::UnknownName)
        )
        .then(|| "Remove the saved rule this server cannot read.".to_owned())
    }

    fn hides_tool(&self, caller: &Authenticated, name: &str) -> bool {
        self.hide_capabilities.load(Ordering::Relaxed)
            && caller.principal == "key:1"
            && name == GET_MAILBOX_CAPABILITIES
    }

    fn skills(&self, caller: &Authenticated) -> Vec<SkillDocument> {
        if !matches!(caller.principal.as_str(), "key:1" | "key:2") {
            return Vec::new();
        }
        [
            "---\nname: \"cross-inbox-search\"\ndescription: \"Colliding skill.\"\n---\n",
            EXTRA_SKILL,
            "---\nname: \"follow-up\"\ndescription: \"Duplicate skill.\"\n---\n",
        ]
        .into_iter()
        .map(|markdown| SkillDocument::from_markdown(markdown).unwrap())
        .collect()
    }

    /// Answers after `wait` milliseconds, panics with `panic` and fails
    /// with `fail`.
    fn call<'a>(&'a self, call: ExtensionCall<'a>) -> ToolFuture<'a> {
        self.record(
            "call",
            call.name,
            call.mailbox,
            call.arguments.as_ref(),
            call.caller,
        );
        let result = if self.hide_capabilities.load(Ordering::Relaxed) {
            json!(call.mailbox_capabilities(Provider::Imap, None))
        } else {
            json!({ "tool": call.name, "mailbox": call.mailbox.map(|mailbox| mailbox.0.clone()) })
        };
        let result = CallToolResult::structured(result);
        let argument = |name| call.arguments.as_ref()?.get(name).cloned();
        let (wait, panics, fails) = (argument("wait"), argument("panic"), argument("fail"));
        Box::pin(async move {
            let wait = wait.and_then(|wait| wait.as_u64()).unwrap_or(0);
            tokio::time::sleep(Duration::from_millis(wait)).await;
            assert!(panics.is_none(), "a tool that panics");
            match fails {
                Some(_) => Err(ErrorData::internal_error("the tool failed", None)),
                None => Ok(result),
            }
        })
    }

    fn instructions(&self) -> Option<String> {
        Some(PARAGRAPH.to_owned())
    }

    fn check<'a>(&'a self, call: ToolCall<'a>) -> CheckFuture<'a> {
        let kind = if call.read_only { "read" } else { "write" };
        self.record(kind, call.name, call.mailbox, call.arguments, call.caller);
        let verdict = match call.name {
            "delete_message" => Err(Refusal::new(
                "deleting mail is turned off for this workspace",
            )),
            "disconnect_mailbox" if call.mailbox.is_none() => {
                Err(Refusal::new("name the mailbox to disconnect"))
            }
            _ => Ok(()),
        };
        Box::pin(std::future::ready(verdict))
    }
}

const HOLD_BCC: &str = "confirm@example.com";

/// Writes the calls and messages it is asked about to the extension's log,
/// and the ends of calls to its own. Over the limit, it lets only reads go
/// ahead; it never lets A send, and gives A's outbox lower ceilings.
struct Usage {
    log: Arc<AccountTools>,
    ends: Mutex<Vec<String>>,
    a: AccountId,
    over_limit: AtomicBool,
    holds: AtomicBool,
    keeps_mail: AtomicBool,
    hold_for_bcc: AtomicBool,
    send_questions: Mutex<Vec<(String, Value)>>,
    refuse_send_message: AtomicBool,
    held_files: Mutex<Option<Value>>,
    change_questions: Mutex<Vec<Value>>,
}

impl Usage {
    fn ends(&self) -> Vec<String> {
        std::mem::take(&mut *self.ends.lock().unwrap())
    }
}

impl UsageHook for Usage {
    fn before_call<'a>(&'a self, call: ToolCall<'a>) -> CheckFuture<'a> {
        self.log.record(
            "usage",
            call.name,
            call.mailbox,
            call.arguments,
            call.caller,
        );
        let verdict = if self.over_limit.load(Ordering::SeqCst) && !call.read_only {
            Err(Refusal::new(OVER_LIMIT))
        } else {
            Ok(())
        };
        Box::pin(std::future::ready(verdict))
    }

    fn holds<'a>(&'a self, call: ToolCall<'a>) -> HoldFuture<'a> {
        if matches!(call.name, "delete_message" | "move_message") {
            self.change_questions
                .lock()
                .unwrap()
                .push(json!(call.arguments.unwrap()));
        }
        let recipient_hold = if self.hold_for_bcc.load(Ordering::SeqCst) {
            let args = json!(call.arguments.unwrap());
            let yes = call.name == "send_message" && args["bcc"] == json!([HOLD_BCC]);
            self.send_questions
                .lock()
                .unwrap()
                .push((call.name.to_owned(), args));
            yes
        } else {
            false
        };
        let holds = self.holds.load(Ordering::SeqCst) || recipient_hold;
        if holds {
            *self.held_files.lock().unwrap() = call
                .arguments
                .and_then(|args| args.get("attachments"))
                .cloned();
            assert!(
                call.arguments
                    .is_some_and(|args| !args.contains_key("hold_id"))
            );
            self.log.push(format!(
                "holds {} {} {}",
                call.name,
                call.caller.principal,
                call.mailbox.unwrap_or(&call.caller.account_id).0
            ));
        }
        Box::pin(std::future::ready(holds))
    }

    fn before_send<'a>(&'a self, sending: Sending<'a>) -> CheckFuture<'a> {
        let kind = sending.tool;
        let (caller, mailbox) = (&sending.caller.principal, &sending.mailbox.0);
        let sent = sending
            .sent_before
            .map_or_else(String::new, |n| format!(" sent_before {n}"));
        self.log.push(format!("{kind} {caller} {mailbox}{sent}"));
        let verdict = if *sending.mailbox == self.a
            || (kind == "send_message" && self.refuse_send_message.load(Ordering::SeqCst))
        {
            Err(Refusal::new(NO_SENDS_LEFT)
                .with_retry_after(45)
                .with_code(ToolErrorCode::RateLimited))
        } else {
            Ok(())
        };
        Box::pin(std::future::ready(verdict))
    }

    fn before_trash<'a>(&'a self, call: ToolCall<'a>) -> CheckFuture<'a> {
        assert_eq!(call.name, "move_message");
        assert!(call.arguments.unwrap()["destination"].is_string());
        let verdict = if self.keeps_mail.load(Ordering::SeqCst) {
            Err(Refusal::new(NO_DELETING))
        } else {
            Ok(())
        };
        Box::pin(std::future::ready(verdict))
    }

    fn after_call(&self, call: ToolCall<'_>, end: CallEnd) {
        let found = end
            .found
            .map_or_else(String::new, |found| format!(" {found}"));
        let held = if end.held { " held" } else { "" };
        let changes = match end.changes {
            Some(Changes::Preview) => " preview".to_owned(),
            Some(Changes::Exact(changed)) => format!(" changed {changed}"),
            _ => String::new(),
        };
        let sent = end.sent.map_or_else(String::new, |n| format!(" sent {n}"));
        let entry = format!(
            "{} {:?}{found}{held}{changes}{sent}",
            call.name, end.outcome
        );
        self.ends.lock().unwrap().push(entry);
    }

    fn outbox_ceilings<'a>(&'a self, outbox: Outbox<'a>) -> CeilingsFuture<'a> {
        let smaller = outbox.tenant == "tenant-a" && *outbox.mailbox == self.a;
        let ceilings = smaller.then(|| OutboxCeilings::new(14 * DAY, 2_000));
        Box::pin(std::future::ready(ceilings))
    }
}

struct Harness {
    extended: Router,
    plain: Router,
    /// With the usage hook and no extension.
    limited: Router,
    /// With the extension and the usage hook.
    both: Router,
    tools: Arc<AccountTools>,
    usage: Arc<Usage>,
    imap_mode: Arc<AtomicU8>,
    imap_mutations: Mutations,
    store: Store,
    a: AccountId,
    b: AccountId,
    d: AccountId,
    /// The stand-in bucket the routers put uploads in, and its server.
    uploads: bucket::StandIn,
    _bucket: wiremock::MockServer,
    _dir: tempfile::TempDir,
}

async fn harness() -> Harness {
    harness_with(|_| {}).await
}

async fn harness_with(configure: impl FnOnce(&mut MailConfig)) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}", dir.path().join("server.db").display());
    let key = MasterKey::parse(&MasterKey::generate_encoded().unwrap()).unwrap();
    let store = Store::connect(&url, &key).await.unwrap();
    let tenant = store.for_tenant("tenant-a");
    let password = SecretString::from("app-password".to_owned());
    let mut ids = Vec::new();
    for email in ["a@example.com", "b@example.com", "c@example.com"] {
        let account = tenant
            .upsert_imap_account(email, &password, Some("retired"))
            .await
            .unwrap();
        ids.push(account.id);
    }
    let d = tenant.upsert_imap_account("d@example.com", &password, None);
    let d = d.await.unwrap().id;
    let (a, b) = (ids[0].clone(), ids[1].clone());
    let e = store
        .for_tenant("tenant-b")
        .upsert_imap_account("e@example.com", &password, Some("retired"))
        .await
        .unwrap()
        .id;
    let imap_mode = Arc::new(AtomicU8::new(ACCEPT));
    let imap_mutations = Mutations::default();
    let mut mail = scripted_mail(
        imap_mode.clone(),
        Arc::default(),
        None,
        Some(imap_mutations.clone()),
    )
    .await;
    configure(&mut mail);
    let bucket_server = wiremock::MockServer::start().await;
    let (uploads, bucket) = bucket::stand_in(&bucket_server).await;
    let bucket: Arc<dyn postkeep::bucket::Bucket> = Arc::new(bucket);
    let tools = Arc::new(AccountTools::default());
    let usage = Arc::new(Usage {
        log: tools.clone(),
        ends: Mutex::default(),
        a: a.clone(),
        over_limit: AtomicBool::new(false),
        holds: AtomicBool::new(false),
        keeps_mail: AtomicBool::new(false),
        hold_for_bcc: AtomicBool::new(false),
        send_questions: Mutex::default(),
        refuse_send_message: AtomicBool::new(false),
        held_files: Mutex::default(),
        change_questions: Mutex::default(),
    });
    let build = |extension: Option<Arc<AccountTools>>, usage: Option<Arc<Usage>>| {
        let mut auth = AuthConfig::new(&format!("https://{HOST}"), app::MCP_PATH).unwrap();
        auth.imap_servers = ImapServers::custom_only("Scripted", mail.clone());
        let config = AppConfig {
            bucket: Some(bucket.clone()),
            auth,
            extra_allowed_hosts: Vec::new(),
            extra_allowed_origins: Vec::new(),
            limits: app::RequestLimits::default(),
            pool: postkeep::pool::PoolConfig::default(),
            watchers: None,
            upstream: None,
            google_push: None,
        };
        let resolver = Arc::new(Keys {
            a: a.clone(),
            b: b.clone(),
            d: d.clone(),
            e: e.clone(),
        });
        let mut extensions = Extensions::new().principal_resolver(resolver);
        if let Some(extension) = extension {
            extensions = extensions.tool_extension(extension);
        }
        if let Some(usage) = usage {
            extensions = extensions.usage_hook(usage);
        }
        app::router_with(
            config,
            store.clone(),
            AcceptAll,
            CancellationToken::new(),
            extensions,
        )
    };
    Harness {
        extended: build(Some(tools.clone()), None),
        plain: build(None, None),
        limited: build(None, Some(usage.clone())),
        both: build(Some(tools.clone()), Some(usage.clone())),
        tools,
        usage,
        imap_mode,
        imap_mutations,
        store,
        a,
        b,
        d,
        uploads,
        _bucket: bucket_server,
        _dir: dir,
    }
}

/// A new upload of `token`'s caller holding `file`: its id.
async fn upload(app: &Router, token: &str, file: &[u8]) -> String {
    let made = call(app, token, "upload_attachment", json!({}))
        .await
        .unwrap();
    let request = Request::put("/upload")
        .header(header::HOST, HOST)
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", made["token"].as_str().unwrap()),
        )
        .body(Body::from(file.to_vec()))
        .unwrap();
    let put = app.clone().oneshot(request).await.unwrap();
    assert_eq!(put.status(), StatusCode::CREATED);
    made["upload_id"].as_str().unwrap().to_owned()
}

fn rpc_request(token: &str, method: &str, params: &Value) -> Request<Body> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    mcp_request::post(HOST, "2025-06-18")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn send_rpc(app: &Router, method: &str, request: Request<Body>) -> Value {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(status, StatusCode::OK, "{method}: {text}");
    serde_json::from_slice(&bytes).unwrap_or_else(|_| panic!("{method}: not JSON: {text}"))
}

async fn rpc(app: &Router, token: &str, method: &str, params: Value) -> Value {
    send_rpc(app, method, rpc_request(token, method, &params)).await
}

/// Calls `tool` and returns `Ok` with the structured output, or `Err` with
/// the error text.
async fn call(app: &Router, token: &str, tool: &str, arguments: Value) -> Result<Value, String> {
    let result = tool_result(app, token, tool, arguments).await;
    if result["isError"] == true {
        Err(result["content"][0]["text"].as_str().unwrap().to_owned())
    } else {
        Ok(result["structuredContent"].clone())
    }
}

async fn tool_result(app: &Router, token: &str, tool: &str, arguments: Value) -> Value {
    let reply = rpc(
        app,
        token,
        "tools/call",
        json!({ "name": tool, "arguments": arguments }),
    )
    .await;
    let result = &reply["result"];
    assert!(result.is_object(), "{tool}: {reply}");
    result.clone()
}

async fn listed(app: &Router, token: &str) -> Vec<Value> {
    let reply = rpc(app, token, "tools/list", json!({})).await;
    reply["result"]["tools"].as_array().unwrap().clone()
}

/// The `cacheScope` of a `tools/list` answer under the 2026-07-28 protocol.
async fn cache_scope(app: &Router) -> Value {
    let method = "tools/list";
    let request = mcp_request::authenticated_2026(HOST, "workspace-key", method, json!({}));
    let reply = send_rpc(app, method, request).await;
    reply["result"]["cacheScope"].clone()
}

async fn instructions(app: &Router) -> String {
    let params = json!({
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": { "name": "test", "version": "1" }
    });
    let reply = rpc(app, "workspace-key", "initialize", params).await;
    reply["result"]["instructions"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn the_extension_lists_its_tools_to_the_callers_it_picks() {
    let h = harness().await;
    let plain = listed(&h.plain, "workspace-key").await;
    let core = plain.len();
    let served: BTreeSet<_> = plain
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    let ours = server_tools().into_iter().map(|(name, ..)| name).chain([
        "delete_message",
        GET_MAILBOX_CAPABILITIES,
        "upload_attachment",
    ]);
    assert_eq!(
        served,
        ours.collect(),
        "server_tools() is not the server's tool list"
    );
    let extended = listed(&h.extended, "workspace-key").await;
    assert_eq!(extended.len(), core + 2, "list_folders stays the server's");
    assert_eq!(&extended[..core], &plain[..]);
    extended.iter().for_each(tool_list::assert_listed_metadata);
    assert_eq!(extended[core]["name"], "get_account");
    assert_eq!(
        extended[core]["inputSchema"]["properties"]["mailbox"],
        json!({
            "description": "Mailbox to use: its id or email address. Omit it to use the default mailbox.",
            "type": "string"
        })
    );
    assert_eq!(extended[core]["annotations"]["readOnlyHint"], true);
    assert_eq!(extended[core]["title"], "get_account");
    assert_eq!(extended[core + 1]["name"], "disconnect_mailbox");
    assert_eq!(
        extended[core + 1]["inputSchema"]["properties"]["mailbox"],
        json!({ "type": "string", "description": "The mailbox to disconnect." })
    );
    assert_eq!(extended[core + 1]["title"], "Disconnect mailbox");
    let schema = &extended[core + 1]["inputSchema"];
    assert_eq!(schema["required"], json!(["mailbox"]));
    let details_schema = &schema["properties"]["details"];
    assert_eq!(
        details_schema["dependentSchemas"]["count"]["properties"]["confirmed"]["type"],
        "boolean"
    );
    assert_eq!(
        details_schema["examples"],
        json!([{ "properties": { "not_a_schema": {} } }])
    );
    let details = &details_schema["properties"];
    assert_eq!(
        details["choice"]["type"],
        json!(["null", "number", "string"])
    );
    assert_eq!(
        details["choice"]["anyOf"],
        json!([{ "$ref": "#/$defs/choice" }, { "const": null }])
    );
    assert_eq!(details["choice"].get("default"), Some(&Value::Null));
    assert_eq!(details["count"]["type"], "integer");
    assert_eq!(details["count"]["allOf"][1]["minimum"], 1);
    let any = json!(["array", "boolean", "null", "number", "object", "string"]);
    assert_eq!(details["forbidden"], json!({ "type": any, "not": {} }));
    assert_eq!(details["unconstrained"], json!({ "type": any }));
    assert_eq!(
        details["recursive"],
        json!({ "$ref": "#/$defs/loop", "type": any })
    );
    let other_app = listed(&h.extended, "other-app").await;
    let account = &other_app[core];
    assert_eq!(account["name"], "get_account");
    assert_eq!(account["title"], "Get account");
    assert_eq!(account["annotations"]["title"], "Get account");
    assert_eq!(account["annotations"]["readOnlyHint"], true);
    assert_eq!(listed(&h.extended, "other-key").await, plain);

    assert_eq!(cache_scope(&h.plain).await, "public");
    assert_eq!(cache_scope(&h.extended).await, "private");

    let plain = instructions(&h.plain).await;
    assert_eq!(
        instructions(&h.extended).await,
        format!("{plain}\n\n{PARAGRAPH}")
    );
    assert_eq!(h.tools.take(), Vec::<String>::new());
}

#[tokio::test]
async fn hides_tool_omits_and_refuses_server_tools_and_exposes_capabilities() {
    let h = harness().await;
    h.tools.hide_capabilities.store(true, Ordering::Relaxed);
    let has_tool = |tools: Vec<Value>| {
        tools
            .iter()
            .any(|tool| tool["name"] == GET_MAILBOX_CAPABILITIES)
    };
    assert!(!has_tool(listed(&h.both, "workspace-key").await));
    assert!(has_tool(listed(&h.both, "other-key").await));
    for arguments in [json!({}), json!({ "mailbox": "absent@example.com" })] {
        let reply = rpc(
            &h.both,
            "workspace-key",
            "tools/call",
            json!({
                "name": GET_MAILBOX_CAPABILITIES, "arguments": arguments,
            }),
        )
        .await;
        assert_eq!(reply["error"]["code"], -32602, "{reply}");
        assert_eq!(reply["error"]["message"], "tool not found");
    }
    assert_eq!(h.tools.take(), Vec::<String>::new());
    assert_eq!(h.usage.ends(), Vec::<String>::new());

    let caps = call(&h.both, "workspace-key", "get_account", json!({}))
        .await
        .unwrap();
    let direct = call(&h.both, "other-key", GET_MAILBOX_CAPABILITIES, json!({}))
        .await
        .unwrap();
    assert_eq!(caps["provider"], "imap");
    assert_eq!(caps["attachments"], direct["attachments"]);
    assert_eq!(caps["attachments"]["upload_enabled"], true);
    assert_eq!(caps["webhooks_available"], false);
}

#[tokio::test]
async fn the_extension_lists_and_serves_its_skills_to_the_callers_it_picks() {
    let h = harness().await;
    let selected = "workspace-key";
    let other = "other-key";
    let extra = SkillDocument::from_markdown(EXTRA_SKILL).unwrap();
    let builtin_uri = "skill://cross-inbox-search/SKILL.md";
    for modern in [false, true] {
        let request = async |app: &Router, token, method, uri: Option<&str>| {
            let params = uri.map_or_else(|| json!({}), |uri| json!({ "uri": uri }));
            if modern {
                let request = mcp_request::authenticated_2026(HOST, token, method, params);
                send_rpc(app, method, request).await
            } else {
                rpc(app, token, method, params).await
            }
        };
        for (method, field) in [("skills/list", "skills"), ("resources/list", "resources")] {
            let plain = request(&h.plain, selected, method, None).await;
            let selected = request(&h.extended, selected, method, None).await;
            let other = request(&h.extended, other, method, None).await;
            let entries = selected["result"][field].as_array().unwrap();
            let builtins = plain["result"][field].as_array().unwrap();
            assert_eq!(entries.len(), builtins.len() + 1);
            assert_eq!(&entries[..builtins.len()], builtins);
            assert_eq!(&other["result"][field], &plain["result"][field]);
            assert_eq!(entries.last().unwrap()["uri"], extra.uri());
            for reply in [&selected, &other] {
                assert_skill_cache_scope(&reply["result"], modern);
            }
        }
        for (method, field, missing) in [
            ("skills/get", "skill", -32602),
            (
                "resources/read",
                "contents",
                if modern { -32602 } else { -32002 },
            ),
        ] {
            let reply = request(&h.extended, selected, method, Some(extra.uri())).await;
            let result = &reply["result"];
            assert_skill_cache_scope(result, modern);
            if method == "skills/get" {
                assert_eq!(result[field]["uri"], extra.uri());
                assert_eq!(
                    result[field]["frontmatter"]["description"],
                    extra.description()
                );
            } else {
                assert_eq!(result[field][0]["uri"], extra.uri());
                assert_eq!(result[field][0]["text"], EXTRA_SKILL);
            }
            let hidden = request(&h.extended, other, method, Some(extra.uri())).await;
            assert_eq!(hidden["error"]["code"], missing);
            let plain = request(&h.plain, selected, method, Some(builtin_uri)).await;
            for token in [selected, other] {
                let builtin = request(&h.extended, token, method, Some(builtin_uri)).await;
                assert_eq!(builtin["result"][field], plain["result"][field]);
                assert_skill_cache_scope(&builtin["result"], modern);
            }
        }
    }
}

fn assert_skill_cache_scope(result: &Value, modern: bool) {
    assert!(result.is_object(), "expected a complete result: {result}");
    if modern {
        assert_eq!(result["cacheScope"], "private");
        assert_eq!(result["ttlMs"], 0);
    } else {
        assert!(result.get("cacheScope").is_none(), "{result}");
        assert!(result.get("ttlMs").is_none(), "{result}");
    }
}

#[tokio::test]
async fn extension_tools_get_the_mailbox_the_call_names() {
    let h = harness().await;
    let key = "workspace-key";
    let b = &h.b.0;
    assert_eq!(
        call(&h.extended, key, "get_account", json!({})).await,
        Ok(json!({ "tool": "get_account", "mailbox": null }))
    );
    assert_eq!(
        h.tools.take(),
        ["read get_account - []", "call get_account - []"]
    );

    let arguments = json!({ "mailbox": "B@example.com", "confirm": true });
    assert_eq!(
        call(&h.extended, key, "disconnect_mailbox", arguments).await,
        Ok(json!({ "tool": "disconnect_mailbox", "mailbox": b }))
    );
    assert_eq!(
        h.tools.take(),
        [
            format!("write disconnect_mailbox {b} [confirm]"),
            format!("call disconnect_mailbox {b} [confirm]"),
        ]
    );

    assert_eq!(
        call(&h.extended, key, "disconnect_mailbox", json!({})).await,
        Err("name the mailbox to disconnect".to_owned())
    );
    assert_eq!(h.tools.take(), ["write disconnect_mailbox - []"]);

    for (mailbox, code) in [
        (json!("c@example.com"), "not_found"),
        (json!(7), "invalid_input"),
    ] {
        let result = tool_result(&h.extended, key, "get_account", json!({"mailbox":mailbox})).await;
        assert_eq!(result["content"][0]["text"], UNKNOWN);
        assert_eq!(
            mcp_request::error_meta(&result),
            json!({"code":code,"retryable":false})
        );
    }
    assert_eq!(h.tools.take(), Vec::<String>::new());

    let params = json!({ "name": "get_account", "arguments": {} });
    let reply = rpc(&h.extended, "other-key", "tools/call", params).await;
    assert_eq!(reply["error"]["message"], "tool not found", "{reply}");
    assert_eq!(h.tools.take(), Vec::<String>::new());

    let error = call(&h.extended, key, "list_folders", json!({}))
        .await
        .unwrap_err();
    assert!(error.starts_with(OPENED), "the server's tool ran: {error}");
    assert_eq!(h.tools.take(), ["read list_folders - []"]);
}

#[tokio::test]
async fn the_extension_and_usage_hook_see_the_narrowed_caller() {
    let h = harness().await;
    let answer = call(
        &h.both,
        "multi-key",
        "get_account",
        json!({ "mailbox": "e@example.com" }),
    )
    .await
    .unwrap();
    let mailbox = answer["mailbox"].as_str().unwrap();
    assert_eq!(
        h.tools.take(),
        [
            format!("read get_account {mailbox} []"),
            format!("usage get_account {mailbox} []"),
            format!("call get_account {mailbox} []"),
        ]
    );
    assert_eq!(
        h.tools.callers.lock().unwrap().as_slice(),
        [(); 3]
            .map(|()| ("tenant-b".to_owned(), "key:2".to_owned()))
            .as_slice()
    );
}

/// Every server tool but `delete_message`, `upload_attachment` and the
/// capabilities one, with arguments, and whether it only reads.
fn server_tools() -> Vec<(&'static str, Value, bool)> {
    vec![
        ("list_folders", json!({}), true),
        ("search_messages", json!({}), true),
        ("get_message", json!({ "id": "m1" }), true),
        (
            "download_attachment",
            json!({ "id": "m1", "attachment_id": "1" }),
            true,
        ),
        (
            "send_message",
            json!({ "to": ["x@example.com"], "subject": "s", "body": "b" }),
            false,
        ),
        ("send_messages", three_messages(), false),
        (
            "reply_to_message",
            json!({ "id": "m1", "body": "b" }),
            false,
        ),
        (
            "create_draft",
            json!({ "to": ["x@example.com"], "subject": "s", "body": "b" }),
            false,
        ),
        ("update_flags", json!({ "id": "m1", "read": true }), false),
        (
            "move_message",
            json!({ "id": "m1", "destination": "Archive" }),
            false,
        ),
        ("create_folder", json!({ "name": "Projects" }), false),
        ("get_webhook_status", json!({}), true),
        ("set_webhook_enabled", json!({ "enabled": false }), false),
        (
            "set_webhook_outbox_limits",
            json!({ "max_events": 50 }),
            false,
        ),
        ("list_webhook_filters", json!({}), true),
        (
            "add_webhook_filter",
            json!({ "action": "allow", "field": "subject", "kind": "contains", "pattern": "x" }),
            false,
        ),
        ("remove_webhook_filter", json!({ "all": true }), false),
    ]
}

#[tokio::test]
async fn the_check_runs_before_every_server_tool() {
    let h = harness().await;
    let key = "workspace-key";
    for (tool, arguments, read_only) in server_tools() {
        let mut keys: Vec<String> = arguments.as_object().unwrap().keys().cloned().collect();
        keys.sort_unstable();
        let mut named = arguments;
        named["mailbox"] = json!("b@example.com");
        let result = call(&h.extended, key, tool, named.clone()).await;
        assert_eq!(
            result,
            call(&h.plain, key, tool, named).await,
            "{tool} ran as it does without the extension"
        );
        let kind = if read_only { "read" } else { "write" };
        assert_eq!(
            h.tools.take(),
            [format!("{kind} {tool} {} [{}]", h.b.0, keys.join(","))],
            "{tool}"
        );
    }

    assert_eq!(
        call(&h.extended, key, "delete_message", json!({ "id": "m1" })).await,
        Err("deleting mail is turned off for this workspace".to_owned())
    );
    assert_eq!(h.tools.take(), ["write delete_message - [id]"]);
    let error = call(&h.plain, key, "delete_message", json!({ "id": "m1" }))
        .await
        .unwrap_err();
    assert!(error.starts_with(OPENED), "{error}");

    let arguments = json!({ "mailbox": "c@example.com" });
    assert_eq!(
        call(&h.extended, key, "list_folders", arguments).await,
        Err(UNKNOWN.to_owned())
    );
    assert_eq!(h.tools.take(), Vec::<String>::new());
}

#[tokio::test]
async fn an_extension_that_does_not_word_a_rejected_password_keeps_the_servers_message() {
    let h = harness().await;
    h.store.mark_password_rejected(&h.b).await.unwrap();
    let (key, named) = ("workspace-key", json!({ "mailbox": "b@example.com" }));
    let status = |app, named| call(app, key, "get_webhook_status", named);
    let plain = status(&h.plain, named.clone()).await.unwrap();
    assert_eq!(plain["state"], "needs_password");
    assert_eq!(status(&h.extended, named).await.unwrap(), plain);
}

#[tokio::test]
async fn the_usage_hook_runs_before_every_tool_call() {
    let h = harness().await;
    let key = "workspace-key";
    let b = &h.b.0;
    assert_eq!(listed(&h.limited, key).await, listed(&h.plain, key).await);
    assert_eq!(cache_scope(&h.limited).await, "public");
    let delete = ("delete_message", json!({ "id": "m1" }), false);
    for (tool, arguments, _) in server_tools().into_iter().chain([delete]) {
        let mut keys: Vec<String> = arguments.as_object().unwrap().keys().cloned().collect();
        keys.sort_unstable();
        let mut named = arguments;
        named["mailbox"] = json!("b@example.com");
        let result = call(&h.limited, key, tool, named.clone()).await;
        let end = if result.is_ok() { "Done" } else { "Failed" };
        let sent = if tool == "send_messages" {
            " sent 0"
        } else {
            ""
        };
        assert_eq!(h.usage.ends(), [format!("{tool} {end}{sent}")]);
        assert_eq!(
            result,
            call(&h.plain, key, tool, named).await,
            "{tool} ran as it does without the hook"
        );
        if matches!(tool, "update_flags" | "move_message") {
            assert_eq!(end, "Failed", "{tool}");
        }
        let mut asked = vec![format!("usage {tool} {b} [{}]", keys.join(","))];
        match tool {
            "send_messages" => asked.push(format!("send_message key:1 {b} sent_before 0")),
            "send_message" => asked.push(format!("send_message key:1 {b}")),
            "reply_to_message" => asked.push(format!("reply_to_message key:1 {b}")),
            _ => {}
        }
        assert_eq!(h.tools.take(), asked, "{tool}");
    }

    let arguments = json!({ "mailbox": "c@example.com" });
    assert_eq!(
        call(&h.limited, key, "list_folders", arguments).await,
        Err(UNKNOWN.to_owned())
    );
    assert_eq!(h.tools.take(), Vec::<String>::new());
    assert_eq!(h.usage.ends(), Vec::<String>::new());
}

fn three_messages() -> Value {
    json!({"save_to_sent": false, "messages": (1..=3).map(|i| json!({
        "to": ["x@example.com"], "subject": format!("Batch message {i}"), "body": "b"
    })).collect::<Vec<_>>()})
}

fn batch_statuses(answer: &Value) -> Vec<&str> {
    answer["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["status"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn the_usage_hook_can_refuse_calls_and_messages() {
    let h = harness().await;
    let key = "workspace-key";
    let a = &h.a.0;
    let message = json!({ "to": ["x@example.com"], "subject": "s", "body": "b" });
    assert_eq!(
        call(&h.limited, key, "send_message", message.clone()).await,
        Err(NO_SENDS_LEFT.to_owned())
    );
    assert_eq!(
        h.tools.take(),
        [
            "usage send_message - [body,subject,to]".to_owned(),
            format!("send_message key:1 {a}"),
        ]
    );
    assert_eq!(h.usage.ends(), ["send_message Refused"]);
    let reply = json!({ "id": "m1", "body": "b" });
    assert_eq!(
        call(&h.limited, key, "reply_to_message", reply).await,
        Err(NO_SENDS_LEFT.to_owned())
    );
    assert_eq!(
        h.tools.take(),
        [
            "usage reply_to_message - [body,id]".to_owned(),
            format!("reply_to_message key:1 {a}"),
        ]
    );
    assert_eq!(h.usage.ends(), ["reply_to_message Refused"]);
    let invalid = json!({ "to": ["nobody"], "subject": "s", "body": "b" });
    assert_eq!(
        call(&h.limited, key, "send_message", invalid).await,
        Err("to: \"nobody\" is not a valid email address".to_owned())
    );
    assert_eq!(h.tools.take(), ["usage send_message - [body,subject,to]"]);
    assert_eq!(h.usage.ends(), ["send_message Failed"]);

    for mailbox in [None, Some("b@example.com")] {
        let mut batch = three_messages();
        if let Some(mailbox) = mailbox {
            h.usage.refuse_send_message.store(true, Ordering::SeqCst);
            batch["mailbox"] = json!(mailbox);
        }
        let selected = if mailbox.is_some() { &h.b.0 } else { a };
        let out = call(&h.limited, key, "send_messages", batch).await.unwrap();
        assert_eq!(
            batch_statuses(&out),
            ["failed", "not_reached", "not_reached"]
        );
        assert_eq!(out["messages"][0]["reason"], NO_SENDS_LEFT);
        assert_eq!(
            h.tools.take()[1..],
            [format!("send_message key:1 {selected} sent_before 0")]
        );
        assert_eq!(ended(&h.usage).await, ["send_messages Refused sent 0"]);
    }

    h.usage.over_limit.store(true, Ordering::SeqCst);
    let result = tool_result(&h.limited, key, "send_message", message).await;
    assert_eq!(result["content"][0]["text"], OVER_LIMIT);
    assert_eq!(
        mcp_request::error_meta(&result),
        json!({"code":"permission_denied","retryable":false})
    );
    assert_eq!(h.tools.take(), ["usage send_message - [body,subject,to]"]);
    assert_eq!(h.usage.ends(), Vec::<String>::new(), "a refused call");
    let error = call(&h.limited, key, "list_folders", json!({}))
        .await
        .unwrap_err();
    assert!(error.starts_with(OPENED), "reading still works: {error}");
    assert_eq!(h.tools.take(), ["usage list_folders - []"]);
    assert_eq!(h.usage.ends(), ["list_folders Failed"]);
}

/// Loopback SMTP submissions, returning the bytes in each session, including
/// a session closed before its DATA acknowledgement when requested (zero-based).
async fn receive_smtp(
    listener: TcpListener,
    sessions: usize,
    uncertain: Option<usize>,
) -> Vec<String> {
    let mut messages = Vec::new();
    for i in 0..sessions {
        messages.push(smtp_session(&listener, uncertain == Some(i)).await);
    }
    messages
}

async fn smtp_session(listener: &TcpListener, uncertain: bool) -> String {
    let (stream, _) = listener.accept().await.unwrap();
    let (read, mut write) = stream.into_split();
    write.write_all(b"220 test ready\r\n").await.unwrap();
    let mut lines = BufReader::new(read).lines();
    let mut raw = String::new();
    while let Some(line) = lines.next_line().await.unwrap() {
        let answer: &[u8] = match line.split(' ').next().unwrap() {
            "EHLO" => b"250-test\r\n250 AUTH PLAIN\r\n",
            "AUTH" => b"235 logged in\r\n",
            "MAIL" | "RCPT" => b"250 ok\r\n",
            "DATA" => {
                write.write_all(b"354 mail data\r\n").await.unwrap();
                loop {
                    let line = lines.next_line().await.unwrap().unwrap();
                    if line == "." {
                        break;
                    }
                    raw.push_str(&line);
                    raw.push_str("\r\n");
                }
                if uncertain {
                    break;
                }
                b"250 accepted\r\n"
            }
            "QUIT" => {
                write.write_all(b"221 bye\r\n").await.unwrap();
                break;
            }
            _ => b"500 unexpected command\r\n",
        };
        write.write_all(answer).await.unwrap();
    }
    raw
}

#[tokio::test]
async fn a_held_send_pins_the_bytes_of_its_uploads() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let h = harness_with(|mail| mail.smtp.port = listener.local_addr().unwrap().port()).await;
    let smtp = tokio::spawn(receive_smtp(listener, 1, None));
    h.usage.holds.store(true, Ordering::SeqCst);
    let key = "search-key";
    let message = |id: &str| {
        json!({"to": ["x@example.com"], "subject": "s", "body": "b", "save_to_sent": false,
            "attachments": [{"upload_id": id, "filename": "data.csv", "content_type": "text/csv"}]})
    };
    let id = upload(&h.limited, key, b"abc").await;
    let held = call(&h.limited, key, "send_message", message(&id))
        .await
        .unwrap();
    assert_eq!(held["status"], "held");
    assert!(
        held["next"]
            .as_str()
            .unwrap()
            .contains("data.csv (3 bytes)"),
        "{held}"
    );
    // The same digest a typed file of these bytes pins.
    let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert_eq!(
        h.usage.held_files.lock().unwrap().as_ref().unwrap()[0]["sha256"],
        digest
    );
    let other = upload(&h.limited, key, b"abd").await;
    let mut swapped = message(&other);
    swapped["hold_id"] = held["hold_id"].clone();
    let error = call(&h.limited, key, "send_message", swapped)
        .await
        .unwrap_err();
    assert!(error.contains("these arguments differ"), "{error}");
    let mut confirm = message(&id);
    confirm["hold_id"] = held["hold_id"].clone();
    let sent = call(&h.limited, key, "send_message", confirm.clone())
        .await
        .unwrap();
    assert_eq!(sent["status"], "sent");
    let raw = tokio::time::timeout(Duration::from_secs(5), smtp)
        .await
        .unwrap()
        .unwrap();
    assert!(raw[0].contains("filename=\"data.csv\"") && raw[0].contains("\r\n\r\nYWJj\r\n"));
    let replay = call(&h.limited, key, "send_message", confirm)
        .await
        .unwrap_err();
    assert!(replay.contains("no upload has this id here"), "{replay}");
    assert!(
        replay.contains("a yes given before this answer doesn't cover it"),
        "{replay}"
    );
    assert!(!replay.contains("Ask for a new one"), "{replay}");
    for hold_id in [None, Some(json!(" \t"))] {
        let mut fresh = message(&id);
        if let Some(hold_id) = hold_id {
            fresh["hold_id"] = hold_id;
        }
        let error = call(&h.limited, key, "send_message", fresh)
            .await
            .unwrap_err();
        assert!(
            error.contains("An earlier send may have used this upload"),
            "{error}"
        );
        assert!(
            error.contains("unless the user, told this, asks you to"),
            "{error}"
        );
        assert!(
            !error.contains("Ask for a new one") && !error.contains("with this hold_id"),
            "{error}"
        );
    }
    let mut draft = message(&id);
    draft.as_object_mut().unwrap().remove("save_to_sent");
    let draft = call(&h.limited, key, "create_draft", draft)
        .await
        .unwrap_err();
    assert!(
        draft.contains("Ask for a new one with upload_attachment"),
        "{draft}"
    );
    // A piece changed in the bucket after the hold refuses the whole send.
    let before = h.uploads.names();
    let changed = upload(&h.limited, key, b"abc").await;
    let held = call(&h.limited, key, "send_message", message(&changed))
        .await
        .unwrap();
    let piece = h
        .uploads
        .names()
        .into_iter()
        .find(|name| !before.contains(name))
        .unwrap();
    h.uploads.objects.lock().unwrap().get_mut(&piece).unwrap()[0] ^= 1;
    let mut confirm = message(&changed);
    confirm["hold_id"] = held["hold_id"].clone();
    let error = call(&h.limited, key, "send_message", confirm)
        .await
        .unwrap_err();
    assert!(
        error.starts_with(
            "attachment \"data.csv\": the uploaded file could not be read; nothing was sent."
        ),
        "{error}"
    );
}

#[tokio::test]
async fn a_held_send_checks_its_handle_before_asking_to_send() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let h = harness_with(|mail| mail.smtp.port = listener.local_addr().unwrap().port()).await;
    let smtp = tokio::spawn(receive_smtp(listener, 6, Some(5)));
    h.usage.holds.store(true, Ordering::SeqCst);
    let key = "workspace-key";
    let message = json!({"to": ["x@example.com"], "subject": "s", "body": "placeholder body"});
    let held = call(&h.limited, key, "send_message", message.clone())
        .await
        .unwrap();
    assert_eq!(held["status"], "held");
    assert!(held.get("message_id").is_none() && held.get("sent_copy").is_none());
    chrono::DateTime::parse_from_rfc3339(held["expires_at"].as_str().unwrap()).unwrap();
    assert!(
        held["next"]
            .as_str()
            .unwrap()
            .contains(held["hold_id"].as_str().unwrap())
    );
    assert_eq!(ended(&h.usage).await, ["send_message Done held"]);
    assert_eq!(
        h.tools.take(),
        [
            "usage send_message - [body,subject,to]".to_owned(),
            format!("holds send_message key:1 {}", h.a.0)
        ]
    );
    let mut confirm = message.clone();
    confirm["hold_id"] = held["hold_id"].clone();
    for token in ["other-key", "other-app"] {
        let error = call(&h.limited, token, "send_message", confirm.clone())
            .await
            .unwrap_err();
        assert!(
            error.starts_with("Not sent by this call: no held message"),
            "{error}"
        );
        assert_eq!(
            h.tools.take(),
            ["usage send_message - [body,hold_id,subject,to]"]
        );
        assert_eq!(ended(&h.usage).await, ["send_message Failed"]);
    }
    let mut wrong = confirm.clone();
    wrong["mailbox"] = json!("b@example.com");
    assert!(
        call(&h.limited, key, "send_message", wrong)
            .await
            .unwrap_err()
            .starts_with("Not sent by this call: no held message")
    );
    h.tools.take();
    h.usage.ends();
    let mut changed = confirm.clone();
    changed["body"] = json!("changed body");
    let result = tool_result(&h.limited, key, "send_message", changed).await;
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("Not sent: these arguments differ")
    );
    assert_eq!(mcp_request::error_meta(&result)["code"], "hold_mismatch");
    assert_eq!(
        h.tools.take(),
        ["usage send_message - [body,hold_id,subject,to]"]
    );
    assert_eq!(ended(&h.usage).await, ["send_message Failed"]);
    let result = tool_result(&h.limited, key, "send_message", confirm.clone()).await;
    assert_eq!(
        mcp_request::error_meta(&result),
        json!({"code":"rate_limited","retryable":true,"retry_after_seconds":45})
    );
    let error = result["content"][0]["text"].as_str().unwrap();
    assert!(
        error.starts_with(NO_SENDS_LEFT) && error.contains("This hold is used up"),
        "{error}"
    );
    assert_eq!(
        h.tools.take(),
        [
            "usage send_message - [body,hold_id,subject,to]".to_owned(),
            format!("send_message key:1 {}", h.a.0)
        ]
    );
    assert_eq!(ended(&h.usage).await, ["send_message Refused"]);
    let result = tool_result(&h.limited, key, "send_message", confirm).await;
    let missing = result["content"][0]["text"].as_str().unwrap();
    assert!(missing.starts_with("Not sent by this call: no held message"));
    assert!(missing.contains("may have sent it already"));
    assert!(missing.contains("a yes given before this answer doesn't cover it"));
    assert_eq!(mcp_request::error_meta(&result)["code"], "hold_expired");
    assert_eq!(
        h.tools.take(),
        ["usage send_message - [body,hold_id,subject,to]"]
    );
    assert_eq!(ended(&h.usage).await, ["send_message Failed"]);

    // On the scripted mailbox, only the exact confirming file can reach SMTP.
    let mut exact = json!({"to": ["x@example.com"], "subject": "s", "body": "b", "save_to_sent": false,
        "attachments": [{"filename": "data.csv", "content_type": "text/csv", "content": "YWJj"}]
    });
    let held = call(&h.limited, "search-key", "send_message", exact.clone())
        .await
        .unwrap();
    assert_eq!(held["status"], "held");
    assert!(
        held["next"]
            .as_str()
            .unwrap()
            .contains("data.csv (3 bytes)")
    );
    assert_eq!(
        *h.usage.held_files.lock().unwrap(),
        Some(json!([{
            "filename": "data.csv", "content_type": "text/csv", "size": 3,
            "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        }]))
    );
    exact["hold_id"] = held["hold_id"].clone();
    let mut other_file = exact.clone();
    other_file["attachments"][0]["content"] = json!("YWJk");
    let error = call(&h.limited, "search-key", "send_message", other_file)
        .await
        .unwrap_err();
    assert!(error.contains("these arguments differ"), "{error}");
    let sent = call(&h.limited, "search-key", "send_message", exact)
        .await
        .unwrap();
    assert_eq!(sent["status"], "sent");
    h.tools.take();
    assert_eq!(
        ended(&h.usage).await,
        [
            "send_message Done held",
            "send_message Failed",
            "send_message Done"
        ]
    );

    // Both tools treat a blank handle as absent, then take it before asking to send.
    for (tool, mut arguments) in [
        ("send_message", message.clone()),
        (
            "reply_to_message",
            json!({"id": "m1", "body": "placeholder reply"}),
        ),
    ] {
        arguments["mailbox"] = json!("b@example.com");
        arguments["hold_id"] = json!("  ");
        let held = call(&h.limited, key, tool, arguments.clone())
            .await
            .unwrap();
        assert_eq!(held["status"], "held");
        assert_eq!(ended(&h.usage).await, [format!("{tool} Done held")]);
        let asked = h.tools.take();
        assert_eq!(asked.len(), 2);
        assert_eq!(asked[1], format!("holds {tool} key:1 {}", h.b.0));
        arguments["hold_id"] = held["hold_id"].clone();
        let error = call(&h.limited, key, tool, arguments).await.unwrap_err();
        assert!(
            error.starts_with(OPENED) && error.contains("This hold is used up"),
            "{error}"
        );
        let asked = h.tools.take();
        assert_eq!(asked.len(), 2);
        assert_eq!(asked[1], format!("{tool} key:1 {}", h.b.0));
        assert_eq!(ended(&h.usage).await, [format!("{tool} Failed")]);
    }
    // An invalid message never asks the hold question.
    let invalid = json!({"to": ["nobody"], "subject": "s", "body": "placeholder"});
    assert!(
        call(&h.limited, key, "send_message", invalid)
            .await
            .unwrap_err()
            .contains("not a valid email")
    );
    assert_eq!(h.tools.take(), ["usage send_message - [body,subject,to]"]);
    h.usage.ends();
    for _ in 0..20 {
        assert_eq!(
            call(&h.limited, key, "send_message", message.clone())
                .await
                .unwrap()["status"],
            "held"
        );
    }
    let result = tool_result(&h.limited, key, "send_message", message).await;
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("Not sent: too many messages")
    );
    assert_eq!(
        mcp_request::error_meta(&result),
        json!({"code":"busy","retryable":true})
    );
    h.tools.take();
    h.usage.ends();
    call(&h.limited, key, "get_webhook_status", json!({}))
        .await
        .unwrap();
    assert_eq!(
        h.tools.take(),
        ["usage get_webhook_status - []"],
        "another tool never asks holds"
    );
    assert_eq!(ended(&h.usage).await, ["get_webhook_status Done"]);

    // Reconnect B to the scripted provider for the batch cases.
    h.store
        .for_tenant("tenant-a")
        .reconnect_imap_account(
            &h.b,
            "b@example.com",
            &SecretString::from("app-password".to_owned()),
            None,
        )
        .await
        .unwrap();
    let mut invalid = three_messages();
    invalid["mailbox"] = json!("b@example.com");
    invalid["messages"][2]["subject"] = json!("two\nlines");
    let error = call(&h.limited, key, "send_messages", invalid)
        .await
        .unwrap_err();
    assert!(
        error.starts_with("message 3:") && error.contains("line breaks"),
        "{error}"
    );
    assert_eq!(
        h.tools.take(),
        [format!(
            "usage send_messages {} [messages,save_to_sent]",
            h.b.0
        )]
    );
    assert_eq!(ended(&h.usage).await, ["send_messages Failed"]);

    for uncertain in [false, true] {
        let mut batch = three_messages();
        batch["mailbox"] = json!("b@example.com");
        batch["hold_id"] = json!("  ");
        if !uncertain {
            h.usage.holds.store(false, Ordering::SeqCst);
            h.usage.hold_for_bcc.store(true, Ordering::SeqCst);
            batch["messages"][1]["bcc"] = json!([HOLD_BCC]);
        }
        let held = call(&h.limited, key, "send_messages", batch.clone())
            .await
            .unwrap();
        assert_eq!(held["result"], "held for the user's yes; nothing sent");
        assert!(held.get("messages").is_none());
        assert!(
            held["next"]
                .as_str()
                .unwrap()
                .contains("each of these 3 messages")
        );
        assert_eq!(ended(&h.usage).await, ["send_messages Done held"]);
        let b = &h.b.0;
        assert_eq!(
            h.tools.take(),
            [
                format!("usage send_messages {b} [hold_id,messages,save_to_sent]"),
                format!("holds send_message key:1 {b}")
            ]
        );
        if !uncertain {
            let questions = std::mem::take(&mut *h.usage.send_questions.lock().unwrap());
            assert_eq!(
                questions,
                [
                    (
                        "send_message".to_owned(),
                        json!({"to": ["x@example.com"], "cc": [], "bcc": [],
                    "subject": "Batch message 1", "body": "b", "save_to_sent": false})
                    ),
                    (
                        "send_message".to_owned(),
                        json!({"to": ["x@example.com"], "cc": [], "bcc": [HOLD_BCC],
                    "subject": "Batch message 2", "body": "b", "save_to_sent": false})
                    ),
                ]
            );
            h.usage.hold_for_bcc.store(false, Ordering::SeqCst);
            h.usage.holds.store(true, Ordering::SeqCst);
        }
        batch["hold_id"] = held["hold_id"].clone();
        let out = call(&h.limited, key, "send_messages", batch.clone())
            .await
            .unwrap();
        let mut checks = vec![
            format!("usage send_messages {b} [hold_id,messages,save_to_sent]"),
            format!("send_message key:1 {b} sent_before 0"),
            format!("send_message key:1 {b} sent_before 1"),
        ];
        if uncertain {
            assert_eq!(batch_statuses(&out), ["sent", "uncertain", "not_reached"]);
            assert!(
                out["messages"][1]["reason"]
                    .as_str()
                    .unwrap()
                    .contains("missing from Sent even when it was sent")
            );
            assert!(
                out["result"]
                    .as_str()
                    .unwrap()
                    .contains("message 2 may have been sent: don't send it again")
            );
            assert_eq!(ended(&h.usage).await, ["send_messages Done sent 1"]);
        } else {
            assert_eq!(batch_statuses(&out), ["sent"; 3], "{out}");
            assert_eq!(out["result"], "3 messages sent");
            checks.push(format!("send_message key:1 {b} sent_before 2"));
            assert_eq!(ended(&h.usage).await, ["send_messages Done sent 3"]);
        }
        assert_eq!(h.tools.take(), checks);
        let again = tool_result(&h.limited, key, "send_messages", batch).await;
        assert_eq!(mcp_request::error_meta(&again)["code"], "hold_expired");
        assert!(
            again["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("a yes given before this answer doesn't cover it")
        );
        assert_eq!(
            h.tools.take(),
            [format!(
                "usage send_messages {b} [hold_id,messages,save_to_sent]"
            )]
        );
        assert_eq!(ended(&h.usage).await, ["send_messages Failed"]);
    }
    let raw = tokio::time::timeout(Duration::from_secs(5), smtp)
        .await
        .unwrap()
        .unwrap();
    assert!(raw[0].contains("filename=\"data.csv\"") && raw[0].contains("\r\n\r\nYWJj\r\n"));
    for (raw, i) in raw.iter().skip(1).zip([1, 2, 3, 1, 2]) {
        assert!(
            raw.contains(&format!("Subject: Batch message {i}\r\n")),
            "{raw}"
        );
    }
}

#[tokio::test]
async fn the_extension_checks_a_call_before_the_usage_hook() {
    let h = harness().await;
    let key = "workspace-key";
    let b = &h.b.0;
    assert_eq!(
        call(&h.both, key, "get_account", json!({})).await,
        Ok(json!({ "tool": "get_account", "mailbox": null }))
    );
    assert_eq!(
        h.tools.take(),
        [
            "read get_account - []",
            "usage get_account - []",
            "call get_account - []"
        ]
    );
    assert_eq!(h.usage.ends(), ["get_account Done"]);
    assert_eq!(
        call(&h.both, key, "delete_message", json!({ "id": "m1" })).await,
        Err("deleting mail is turned off for this workspace".to_owned())
    );
    assert_eq!(h.tools.take(), ["write delete_message - [id]"]);
    assert_eq!(h.usage.ends(), Vec::<String>::new(), "the check refused it");

    let message = json!({
        "mailbox": "b@example.com",
        "to": ["x@example.com"],
        "subject": "s",
        "body": "b"
    });
    let error = call(&h.both, key, "send_message", message)
        .await
        .unwrap_err();
    assert!(error.starts_with(OPENED), "the hook let B send: {error}");
    assert_eq!(
        h.tools.take(),
        [
            format!("write send_message {b} [body,subject,to]"),
            format!("usage send_message {b} [body,subject,to]"),
            format!("send_message key:1 {b}"),
        ]
    );

    h.usage.over_limit.store(true, Ordering::SeqCst);
    let arguments = json!({ "mailbox": "b@example.com" });
    assert_eq!(
        call(&h.both, key, "disconnect_mailbox", arguments).await,
        Err(OVER_LIMIT.to_owned())
    );
    assert_eq!(
        h.tools.take(),
        [
            format!("write disconnect_mailbox {b} []"),
            format!("usage disconnect_mailbox {b} []"),
        ]
    );
    assert_eq!(h.usage.ends(), ["send_message Failed"]);
}

/// The ends the usage hook hears within five seconds; none follows.
async fn ended(usage: &Usage) -> Vec<String> {
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if !usage.ends.lock().unwrap().is_empty() {
            break;
        }
    }
    let ends = usage.ends();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(usage.ends(), Vec::<String>::new(), "after {ends:?}");
    ends
}

fn inbox_selection(uid: u32) -> SearchSelection {
    SearchSelection {
        folder: "INBOX".to_owned(),
        criteria: Criteria {
            until: Some(Cutoff::Imap {
                uid,
                uid_validity: 1,
            }),
            ..Criteria::default()
        },
    }
}

async fn delete_error(h: &Harness, key: &str, args: Value, code: &str) -> String {
    let result = tool_result(&h.limited, key, "delete_message", args).await;
    assert_eq!(mcp_request::error_meta(&result)["code"], code, "{result}");
    result["content"][0]["text"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn bulk_delete_holds_once_and_checks_its_handle_before_changing_mail() {
    let h = harness().await;
    h.imap_mode.store(imap::TRASH, Ordering::SeqCst);
    h.usage.holds.store(true, Ordering::SeqCst);
    let ids = [1, 2].map(|uid| imap_id("INBOX", uid, Some(1)));
    let key = "search-key";
    let delete = |args| call(&h.limited, key, "delete_message", args);
    let held = delete(json!({"ids": ids})).await.unwrap();
    assert_eq!(held["result"], "held for the user's yes; nothing deleted");
    assert_eq!(held["counts"]["changed"], 0);
    chrono::DateTime::parse_from_rfc3339(held["expires_at"].as_str().unwrap()).unwrap();
    assert_eq!(ended(&h.usage).await, ["delete_message Done held"]);
    assert_eq!(
        h.usage.change_questions.lock().unwrap().as_slice(),
        &[json!({
            "id": null, "ids": ids, "folder": null, "uid": null, "selection": null,
            "dry_run": false, "list_all": false, "permanent": false
        })]
    );
    let mut confirm = json!({"ids": ids, "hold_id": held["hold_id"]});
    delete_error(
        &h,
        key,
        json!({"ids": [ids[1]], "hold_id": held["hold_id"]}),
        "hold_mismatch",
    )
    .await;
    delete_error(
        &h,
        key,
        json!({"id": ids[0], "hold_id": held["hold_id"]}),
        "hold_mismatch",
    )
    .await;
    assert_eq!(
        h.usage.ends(),
        ["delete_message Failed", "delete_message Failed"]
    );
    let changed = delete(confirm.clone()).await.unwrap();
    assert_eq!(changed["counts"]["changed"], 2);
    assert!(changed.get("hold_id").is_none());
    assert_eq!(ended(&h.usage).await, ["delete_message Done changed 2"]);
    delete_error(&h, key, confirm.clone(), "hold_expired").await;
    assert_eq!(h.usage.change_questions.lock().unwrap().len(), 1);

    let held = call(
        &h.limited,
        "workspace-key",
        "delete_message",
        json!({"ids": ids}),
    )
    .await
    .unwrap();
    confirm["hold_id"] = held["hold_id"].clone();
    let mut wrong = confirm.clone();
    wrong["mailbox"] = json!("b@example.com");
    delete_error(&h, "workspace-key", wrong, "hold_expired").await;
    let failed = call(
        &h.limited,
        "workspace-key",
        "delete_message",
        confirm.clone(),
    )
    .await
    .unwrap_err();
    assert!(failed.contains("This hold is used up"), "{failed}");
    delete_error(&h, "workspace-key", confirm, "hold_expired").await;
}

#[tokio::test]
async fn permanent_deletes_hold_only_after_checks_and_single_trash_and_preview_bypass() {
    let h = harness().await;
    h.imap_mode.store(imap::TRASH, Ordering::SeqCst);
    h.usage.holds.store(true, Ordering::SeqCst);
    let key = "search-key";
    let delete = |args| call(&h.limited, key, "delete_message", args);
    let id = imap_id("INBOX", 1, Some(1));
    delete_error(
        &h,
        key,
        json!({"folder": "INBOX", "uid": 1, "permanent": true}),
        "stale_id",
    )
    .await;
    let preview = delete(json!({"ids": [id], "dry_run": true})).await.unwrap();
    assert!(preview.get("hold_id").is_none());
    let one = delete(json!({"id": id})).await.unwrap();
    assert_eq!(one["counts"]["changed"], 1);
    assert!(one.get("hold_id").is_none());
    assert!(h.usage.change_questions.lock().unwrap().is_empty());
    let id = imap_id("INBOX", 2, Some(1));
    let held = delete(json!({"id": id, "permanent": true})).await.unwrap();
    assert!(held["hold_id"].is_string());
    assert!(held["next"].as_str().unwrap().contains("can't be undone"));
    let changed = delete(json!({"id": id, "permanent": true, "hold_id": held["hold_id"]}))
        .await
        .unwrap();
    assert_eq!(changed["counts"]["changed"], 1);
    assert_eq!(h.usage.change_questions.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn confirmed_imap_deletes_only_use_uid_scoped_mutations() {
    let cases: &[(bool, u8, &[&str])] = &[
        (false, imap::TRASH_LEGACY, &[]),
        (true, imap::TRASH_MOVE, &[]),
        (false, imap::TRASH_MOVE, &[r#"UID MOVE 1 "Papierkorb""#]),
        (
            false,
            imap::TRASH_UIDPLUS,
            &[
                r#"UID COPY 1 "Papierkorb""#,
                r"UID STORE 1 +FLAGS.SILENT (\Deleted)",
                "UID EXPUNGE 1",
            ],
        ),
        (
            true,
            imap::TRASH_UIDPLUS,
            &[r"UID STORE 1 +FLAGS.SILENT (\Deleted)", "UID EXPUNGE 1"],
        ),
    ];
    for &(permanent, mode, commands) in cases {
        let h = harness().await;
        h.imap_mode.store(mode, Ordering::SeqCst);
        h.usage.holds.store(true, Ordering::SeqCst);
        let key = "search-key";
        let id = imap_id("INBOX", 1, Some(1));
        let mut args = if permanent {
            json!({"id": id, "permanent": true})
        } else {
            json!({"ids": [id]})
        };
        let held = call(&h.limited, key, "delete_message", args.clone())
            .await
            .unwrap();
        assert!(h.imap_mutations.lock().unwrap().is_empty());
        args["hold_id"] = held["hold_id"].clone();
        if commands.is_empty() {
            let error = delete_error(&h, key, args.clone(), "unsupported").await;
            assert!(
                error.contains(if permanent {
                    "UIDPLUS (UID EXPUNGE)"
                } else {
                    "MOVE (UID MOVE) or UIDPLUS"
                }),
                "{error}"
            );
            assert!(error.contains("This hold is used up"), "{error}");
            delete_error(&h, key, args, "hold_expired").await;
        } else {
            let changed = call(&h.limited, key, "delete_message", args).await.unwrap();
            assert_eq!(changed["counts"]["changed"], 1);
        }
        assert_eq!(
            h.imap_mutations.lock().unwrap().as_slice(),
            commands,
            "permanent={permanent}, mode={mode}"
        );
    }
}

/// iCloud's way: it can't move, so the original is removed after a copy.
#[tokio::test]
async fn kept_mail_moves_on_icloud_only_with_uid_scoped_mutations() {
    let cases: &[(u8, &[&str])] = &[
        (
            imap::ICLOUD,
            &[
                r#"UID COPY 1 "Projects""#,
                r"UID STORE 1 +FLAGS.SILENT (\Deleted)",
                "UID EXPUNGE 1",
            ],
        ),
        (imap::ICLOUD_LEGACY, &[]),
    ];
    for &(mode, commands) in cases {
        let h = harness().await;
        h.imap_mode.store(mode, Ordering::SeqCst);
        h.usage.keeps_mail.store(true, Ordering::SeqCst);
        let ids = [1, 2].map(|uid| imap_id("INBOX", uid, Some(1)));
        for destination in ["Deleted Messages", "Junk"] {
            let args = json!({"id": ids[0], "destination": destination});
            assert_move_refused(&h, args, NO_DELETING).await;
        }
        let args = json!({"id": ids[0], "destination": "Projects"});
        let moved = tool_result(&h.limited, "search-key", "move_message", args).await;
        if commands.is_empty() {
            assert_eq!(mcp_request::error_meta(&moved)["code"], "unsupported");
            let text = moved["content"][0]["text"].as_str().unwrap();
            assert!(text.contains("only the chosen messages"), "{text}");
        } else {
            assert_eq!(moved["structuredContent"]["counts"]["changed"], 1);
            // The other mail is still there.
            let args = json!({"ids": ids, "destination": "Projects", "dry_run": true});
            let left = call(&h.limited, "search-key", "move_message", args)
                .await
                .unwrap();
            assert_eq!(left["counts"]["changed"], 1);
            assert_eq!(left["counts"]["not_found"], 1);
        }
        assert_eq!(h.imap_mutations.lock().unwrap().as_slice(), commands);
    }
}

#[tokio::test]
async fn a_disabled_imap_permanent_delete_does_not_ask_for_a_hold() {
    let h = harness_with(|mail| mail.permanent_delete = false).await;
    h.usage.holds.store(true, Ordering::SeqCst);
    for args in [
        json!({"id": imap_id("INBOX", 1, Some(1)), "permanent": true}),
        json!({"folder": "INBOX", "uid": 1, "permanent": true}),
    ] {
        let error = delete_error(&h, "search-key", args, "invalid_input").await;
        assert!(
            error.contains("would only remove this folder's label"),
            "{error}"
        );
    }
    assert!(h.usage.change_questions.lock().unwrap().is_empty());
    assert_eq!(
        h.usage.ends(),
        ["delete_message Failed", "delete_message Failed"]
    );
}

#[tokio::test]
async fn only_held_bulk_deletes_require_versioned_imap_ids() {
    let h = harness().await;
    h.imap_mode.store(imap::NO_UIDVALIDITY, Ordering::SeqCst);
    h.usage.holds.store(true, Ordering::SeqCst);
    let key = "search-key";
    let ids = [imap_id("INBOX", 1, None)];
    let error = delete_error(&h, key, json!({"ids": ids}), "stale_id").await;
    assert!(error.contains("held bulk deletion is unavailable for this folder"));
    let held = call(
        &h.limited,
        key,
        "delete_message",
        json!({"ids": [imap_id("INBOX", 1, Some(1))]}),
    )
    .await
    .unwrap();
    assert!(held["hold_id"].is_string());
    delete_error(
        &h,
        key,
        json!({"ids": ids, "hold_id": held["hold_id"]}),
        "hold_mismatch",
    )
    .await;
    delete_error(
        &h,
        key,
        json!({"ids": ids, "hold_id": "unused", "dry_run": true}),
        "hold_expired",
    )
    .await;
    assert_eq!(
        h.usage.ends(),
        [
            "delete_message Failed",
            "delete_message Done held",
            "delete_message Failed",
            "delete_message Failed"
        ]
    );
    h.usage.holds.store(false, Ordering::SeqCst);
    let ordinary = call(&h.limited, key, "delete_message", json!({"ids": ids}))
        .await
        .unwrap();
    assert_eq!(ordinary["counts"]["changed"], 1);
}

#[tokio::test]
async fn a_held_selection_pins_exactly_one_page() {
    let h = harness().await;
    h.imap_mode.store(imap::TRASH, Ordering::SeqCst);
    h.usage.holds.store(true, Ordering::SeqCst);
    let key = "search-key";
    let delete = |args| call(&h.limited, key, "delete_message", args);
    let account = &h.d;
    let mut search = inbox_selection(1_003);
    let selection = search.encode(account).unwrap();
    let held = delete(json!({"selection": selection, "list_all": true}))
        .await
        .unwrap();
    assert_eq!(
        held["result"],
        "held for the user's yes: 2 messages match in this call; nothing deleted"
    );
    let args = h.usage.change_questions.lock().unwrap()[0].clone();
    assert_eq!(args["selection"], selection);
    assert!(args.get("selected_ids").is_none());
    assert!(args["ids"].is_null());
    let confirm = json!({"selection": selection, "hold_id": held["hold_id"], "list_all": true});
    search.criteria.until = Some(Cutoff::Imap {
        uid: 1_002,
        uid_validity: 1,
    });
    delete_error(&h, key, json!({"selection": search.encode(account).unwrap(), "hold_id": held["hold_id"], "list_all": true}), "hold_mismatch").await;
    for mode in [imap::TRASH_ADDED, imap::TRASH_SWAPPED, imap::TRASH_EMPTY] {
        h.imap_mode.store(mode, Ordering::SeqCst);
        delete_error(&h, key, confirm.clone(), "hold_mismatch").await;
    }
    h.imap_mode.store(imap::TRASH, Ordering::SeqCst);
    let changed = delete(confirm.clone()).await.unwrap();
    let new_ids = [1, 2].map(|uid| {
        (
            imap_id("INBOX", uid, Some(1)),
            imap_id("Papierkorb", uid, Some(2)),
        )
    });
    assert_eq!(
        changed["new_ids"],
        json!(std::collections::BTreeMap::from(new_ids))
    );
    delete_error(&h, key, confirm, "hold_expired").await;
    let empty = delete(json!({"selection": selection})).await.unwrap();
    assert!(empty.get("hold_id").is_none());
    assert_eq!(h.usage.change_questions.lock().unwrap().len(), 1);

    // The first page's used handle cannot authorize the remaining matches.
    h.imap_mode.store(imap::TRASH_MORE, Ordering::SeqCst);
    search.criteria.until = Some(Cutoff::Imap {
        uid: 1_003,
        uid_validity: 1,
    });
    let selection = search.encode(account).unwrap();
    let held = delete(json!({"selection": selection})).await.unwrap();
    assert!(
        held["next"]
            .as_str()
            .unwrap()
            .contains("more match after them")
    );
    let changed = delete(json!({"selection": selection, "hold_id": held["hold_id"]}))
        .await
        .unwrap();
    assert_eq!(changed["counts"]["changed"], postkeep::tools::MOST_IDS);
    let next = delete(json!({"selection": selection})).await.unwrap();
    assert_ne!(next["hold_id"], held["hold_id"]);
    assert!(next["hold_id"].is_string());
}

#[tokio::test]
async fn only_bulk_moves_to_trash_are_refused_when_the_hook_holds() {
    let h = harness().await;
    h.imap_mode.store(imap::TRASH, Ordering::SeqCst);
    h.usage.holds.store(true, Ordering::SeqCst);
    let run = |args| call(&h.limited, "search-key", "move_message", args);
    let ids = [1, 2].map(|uid| imap_id("INBOX", uid, Some(1)));
    for dry_run in [true, false] {
        let refused = run(json!({"ids": ids, "destination": "Papierkorb", "dry_run": dry_run}))
            .await
            .unwrap_err();
        assert!(
            refused.contains("use delete_message with the same ids or selection"),
            "{refused}"
        );
    }
    assert_eq!(h.usage.change_questions.lock().unwrap().len(), 2);
    let selection = inbox_selection(2).encode(&h.d).unwrap();
    let refused = run(json!({"selection": selection, "destination": "Papierkorb"}))
        .await
        .unwrap_err();
    assert!(refused.contains("use delete_message with the same ids or selection"));
    let one = run(json!({"id": ids[0], "destination": "Papierkorb"}))
        .await
        .unwrap();
    assert_eq!(one["counts"]["changed"], 1);
    assert_eq!(h.usage.change_questions.lock().unwrap().len(), 3);
    h.usage.holds.store(false, Ordering::SeqCst);
    let bulk = run(json!({"ids": [ids[1]], "destination": "Papierkorb"}))
        .await
        .unwrap();
    assert_eq!(bulk["counts"]["changed"], 1);
    h.imap_mode.store(imap::NO_TRASH, Ordering::SeqCst);
    h.usage.holds.store(true, Ordering::SeqCst);
    let archive = run(json!({"ids": [imap_id("INBOX", 3, Some(1))], "destination": "Archive"}))
        .await
        .unwrap();
    assert_eq!(archive["counts"]["changed"], 1);

    h.imap_mode.store(imap::FALLBACK_TRASH, Ordering::SeqCst);
    let id = imap_id("INBOX", 4, Some(1));
    let refused = run(json!({"ids": [id], "destination": "Trash"}))
        .await
        .unwrap_err();
    assert!(refused.contains("use delete_message with the same ids or selection"));
    let deleted = call(
        &h.limited,
        "search-key",
        "delete_message",
        json!({"id": id}),
    )
    .await
    .unwrap();
    assert_eq!(deleted["new_ids"][&id], imap_id("Trash", 4, Some(2)));

    // Beside a marked trash, a plain "Trash" and the spam still take bulk moves.
    h.imap_mode.store(imap::MARKED, Ordering::SeqCst);
    for (uid, destination) in [(5, "Trash"), (6, "Werbung"), (7, "Ablage")] {
        let ids = [imap_id("INBOX", uid, Some(1))];
        let moved = run(json!({"ids": ids, "destination": destination})).await;
        assert_eq!(moved.unwrap()["counts"]["changed"], 1, "{destination}");
    }
}

#[tokio::test]
async fn bulk_moves_refuse_advertised_trash_even_with_a_configured_trash() {
    let h = harness_with(|mail| mail.trash_folder = Some("Custom Trash".to_owned())).await;
    h.imap_mode.store(imap::TRASH, Ordering::SeqCst);
    h.usage.holds.store(true, Ordering::SeqCst);
    for destination in ["Papierkorb", "Custom Trash"] {
        let refused = call(
            &h.limited,
            "search-key",
            "move_message",
            json!({"ids": [imap_id("INBOX", 1, Some(1))], "destination": destination}),
        )
        .await
        .unwrap_err();
        assert!(
            refused.contains("use delete_message with the same ids or selection"),
            "{destination}: {refused}"
        );
    }
}

/// Calls `move_message`, which must fail with the hook's refusal `text`, and
/// checks that the hook hears it and that no mail changed.
async fn assert_move_refused(h: &Harness, args: Value, text: &str) {
    let before = h.imap_mutations.lock().unwrap().len();
    h.usage.ends();
    let shown = args.to_string();
    let refused = tool_result(&h.limited, "search-key", "move_message", args).await;
    assert_eq!(refused["content"][0]["text"], text, "{shown}");
    let meta = mcp_request::error_meta(&refused);
    assert_eq!(meta["code"], "permission_denied", "{shown}");
    assert_eq!(h.usage.ends(), ["move_message Refused"], "{shown}");
    assert_eq!(h.imap_mutations.lock().unwrap().len(), before, "{shown}");
}

#[tokio::test]
async fn no_move_reaches_trash_or_spam_when_the_hook_keeps_mail() {
    let h = harness().await;
    h.imap_mode.store(imap::MARKED, Ordering::SeqCst);
    h.usage.keeps_mail.store(true, Ordering::SeqCst);
    // Refusing every such move wins over refusing only bulk ones.
    h.usage.holds.store(true, Ordering::SeqCst);
    let ids = [1, 2].map(|uid| imap_id("INBOX", uid, Some(1)));
    let selection = inbox_selection(2).encode(&h.d).unwrap();
    let targets = [
        json!({"id": ids[0]}),
        json!({"ids": ids}),
        json!({"selection": selection}),
    ];
    let to = |target: &Value, destination: &str, dry_run: bool| {
        let mut args = target.clone();
        args["destination"] = json!(destination);
        args["dry_run"] = json!(dry_run);
        args
    };
    for destination in [
        "Papierkorb",
        "Papierkorb/2026",
        "Werbung",
        "Ablage",
        "Trash",
    ] {
        for target in &targets {
            for dry_run in [true, false] {
                assert_move_refused(&h, to(target, destination, dry_run), NO_DELETING).await;
            }
        }
    }
    let moves = async |args: Value| {
        let moved = call(&h.limited, "search-key", "move_message", args).await;
        moved.unwrap()["counts"]["changed"].clone()
    };
    // Any other folder takes the mail, and mail can leave the trash.
    let trashed = json!({"id": imap_id("Papierkorb", 3, Some(1))});
    assert_eq!(moves(to(&trashed, "INBOX", false)).await, 1);
    assert_eq!(moves(to(&targets[2], "Projects", true)).await, 2);
    assert_eq!(moves(to(&targets[2], "Projects", false)).await, 2);

    // A mailbox that marks nothing opens only the inbox and the archive.
    h.imap_mode.store(imap::UNMARKED, Ordering::SeqCst);
    let ids = [4, 5].map(|uid| imap_id("INBOX", uid, Some(1)));
    for target in [json!({"id": ids[0]}), json!({"ids": ids})] {
        for dry_run in [true, false] {
            assert_move_refused(&h, to(&target, "Projects", dry_run), IN_DOUBT).await;
        }
    }
    assert_eq!(moves(to(&json!({"ids": ids}), "Archive", false)).await, 2);
    let commands = [
        r#"UID MOVE 3 "INBOX""#,
        r#"UID MOVE 1:2 "Projects""#,
        r#"UID MOVE 4:5 "Archive""#,
    ];
    assert_eq!(h.imap_mutations.lock().unwrap().as_slice(), commands);
}

#[tokio::test]
async fn the_usage_hook_hears_a_preview_and_an_exact_change() {
    let h = harness().await;
    h.imap_mode.store(imap::GMAIL, Ordering::SeqCst);
    let ids = [1, 2].map(|uid| imap_id("All", uid, Some(1)));
    for (destination, dry_run, expected) in [
        ("Receipts", true, "move_message Done preview"),
        ("Receipts", false, "move_message Done changed 1"),
        ("Receipts", false, "move_message Done changed 0"),
        ("INBOX", true, "move_message Done preview"),
        ("INBOX", false, "move_message Done"),
    ] {
        call(
            &h.limited,
            "search-key",
            "move_message",
            json!({ "ids": ids, "destination": destination, "dry_run": dry_run }),
        )
        .await
        .unwrap();
        assert_eq!(h.usage.ends(), [expected]);
    }
}

#[tokio::test]
async fn the_usage_hook_hears_once_how_each_call_it_allowed_ended() {
    let h = harness().await;
    let key = "workspace-key";
    let search = json!({ "offset": 10 });
    let found = call(&h.limited, "search-key", "search_messages", search).await;
    assert_eq!(found.unwrap()["total"], 3);
    assert_eq!(h.usage.ends(), ["search_messages Done 3"]);

    let failing = json!({ "name": "get_account", "arguments": { "fail": true } });
    let reply = rpc(&h.both, key, "tools/call", failing).await;
    assert_eq!(reply["error"]["message"], "the tool failed", "{reply}");
    assert_eq!(h.usage.ends(), ["get_account Failed"]);
    let unlisted = json!({ "name": "get_account", "arguments": {} });
    let reply = rpc(&h.both, "other-key", "tools/call", unlisted).await;
    assert_eq!(reply["error"]["message"], "tool not found", "{reply}");
    assert_eq!(h.usage.ends(), Vec::<String>::new());

    // A client that leaves: the call runs on, and the hook hears its end.
    let slow = json!({ "name": "get_account", "arguments": { "wait": 500 } });
    let request = rpc_request(key, "tools/call", &slow);
    let started = async {
        let entry = "call get_account - [wait]".to_owned();
        let wait = async {
            while !h.tools.log.lock().unwrap().contains(&entry) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let waited = tokio::time::timeout(Duration::from_secs(5), wait).await;
        assert!(waited.is_ok(), "the tool didn't start within 5 s");
    };
    tokio::select! {
        _ = h.both.clone().oneshot(request) => panic!("it answered before the tool ended"),
        () = started => {}
    }
    assert_eq!(h.usage.ends(), Vec::<String>::new(), "the tool still runs");
    assert_eq!(ended(&h.usage).await, ["get_account Done"]);

    // A call dropped before it answered.
    let panics = json!({ "name": "get_account", "arguments": { "panic": true } });
    let request = rpc_request(key, "tools/call", &panics);
    let call = tokio::time::timeout(Duration::from_secs(1), h.both.clone().oneshot(request));
    let _ = call.await;
    assert_eq!(ended(&h.usage).await, ["get_account Failed"]);
}

/// Retention and event cap, then the ceilings for both, from a webhook
/// status.
fn outbox(status: &Value) -> [i64; 4] {
    [
        "outbox_retention_seconds",
        "outbox_max_events",
        "outbox_max_retention_seconds",
        "outbox_max_events_limit",
    ]
    .map(|field| status[field].as_i64().unwrap())
}

#[tokio::test]
async fn the_usage_hook_can_lower_a_mailbox_s_outbox_ceilings() {
    let h = harness().await;
    let key = "workspace-key";
    let status = call(&h.limited, key, "get_webhook_status", json!({})).await;
    assert_eq!(outbox(&status.unwrap()), [7 * DAY, 1_000, 14 * DAY, 2_000]);
    let named = json!({ "mailbox": "b@example.com" });
    let status = call(&h.limited, key, "get_webhook_status", named).await;
    assert_eq!(outbox(&status.unwrap()), [7 * DAY, 1_000, 30 * DAY, 10_000]);

    let limits = "set_webhook_outbox_limits";
    let longer = json!({ "retention": "20d" });
    let range = "outbox retention must be from 3600 seconds (1 hour) to 1209600 seconds \
                 (14 days), not 1728000 seconds (20 days)";
    assert_eq!(
        call(&h.limited, key, limits, longer.clone()).await,
        Err(range.to_owned())
    );
    assert_eq!(
        call(&h.limited, key, limits, json!({ "max_events": 2_001 })).await,
        Err("outbox max events must be from 1 to 2000, not 2001".to_owned())
    );
    let error = call(&h.plain, key, limits, longer).await.unwrap_err();
    assert!(error.starts_with("No webhook is saved"), "{error}");

    let settings = WebhookSettings {
        enabled: false,
        url: "https://hooks.example.com/a".to_owned(),
        auth_header: None,
        signing: true,
        signing_secret: SecretString::from("whsec_test".to_owned()),
        include_sender: false,
    };
    h.store.save_webhook(&h.a, &settings).await.unwrap();
    let most = json!({ "retention": "14d", "max_events": 2_000 });
    let update = call(&h.limited, key, limits, most).await.unwrap();
    assert_eq!(outbox(&update), [14 * DAY, 2_000, 14 * DAY, 2_000]);
    assert_eq!(update["outbox_retention_source"], "account");

    // Set before the ceilings were lowered: reported as stored, which is
    // what pruning keeps.
    let month = OutboxLimitChange::Set(30 * DAY);
    h.store
        .set_webhook_outbox_limits(&h.a, month, OutboxLimitChange::Keep)
        .await
        .unwrap();
    let off = json!({ "enabled": false });
    let status = call(&h.limited, key, "set_webhook_enabled", off).await;
    assert_eq!(outbox(&status.unwrap()), [30 * DAY, 2_000, 14 * DAY, 2_000]);
    let update = call(&h.limited, key, limits, json!({ "reset": true })).await;
    let update = update.unwrap();
    assert_eq!(outbox(&update), [7 * DAY, 1_000, 14 * DAY, 2_000]);
    assert_eq!(update["outbox_retention_source"], "default");
}

#[tokio::test]
async fn an_unknown_saved_filter_uses_callback_wording_but_not_its_error_code() {
    let h = harness().await;
    let settings = WebhookSettings {
        enabled: false,
        url: "https://hooks.example.com/example".to_owned(),
        auth_header: None,
        signing: false,
        signing_secret: SecretString::from(String::new()),
        include_sender: false,
    };
    h.store.save_webhook(&h.a, &settings).await.unwrap();
    h.store
        .add_webhook_filter_rule(
            &h.a,
            &NewFilterRule {
                action: "block".to_owned(),
                field: "unknown_field".to_owned(),
                kind: "equals".to_owned(),
                pattern: SecretString::from("example".to_owned()),
            },
            10,
            |_| Ok(()),
        )
        .await
        .unwrap();
    let rule = |pattern| json!({"action":"block","field":"from","kind":"regex","pattern":pattern});
    let call = |args| tool_result(&h.extended, "workspace-key", "add_webhook_filter", args);
    let unknown = call(rule("example")).await;
    assert_eq!(
        unknown["content"][0]["text"],
        "Remove the saved rule this server cannot read."
    );
    assert_eq!(mcp_request::error_meta(&unknown)["code"], "unsupported");
    let invalid = call(rule("[")).await;
    assert_eq!(mcp_request::error_meta(&invalid)["code"], "invalid_input");
}
