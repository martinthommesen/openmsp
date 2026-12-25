import { Button, InlineAlert } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useId, useState } from "react"
import { runWithResilientRpc } from "../runtime/openmsp_data"
import {
  callbackError,
  bindingSecretError,
  readScope,
  secretError,
  type ExecutionPlane,
} from "../runtime/integration_config"
import { hubApis, webhookEvents, eventQuery } from "../runtime/webhook_events"
import { canonicalizeJsonForCompare } from "../runtime/json_compare"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { useDraft } from "./TenantWorkspace"
import { ValidatedField } from "./ValidatedField"
import { ui } from "./workspace.styles"

export function useRegistrationDraft() {
  const draft = useDraft()
  const [receipt, setReceipt] = useState<{
    id: string
    message: string
  } | null>(null)
  return {
    dirty: draft.dirty,
    confirmation: receipt?.message,
    edit() {
      draft.edit()
      setReceipt(null)
    },
    confirm(id: string, message: string) {
      draft.saved()
      setReceipt({ id, message })
    },
    removed(id: string) {
      setReceipt((current) => (current?.id === id ? null : current))
    },
  }
}

type FormProps = {
  headingId: string
  tenantId: string
  draft: ReturnType<typeof useRegistrationDraft>
  announce: (message: string) => void
  saved: (id: string) => Promise<void>
}

const styles = stylex.create({
  fields: { margin: 0, padding: 0, borderWidth: 0, minInlineSize: 0 },
})

function sameConfig(stored: string, sent: string) {
  try {
    return (
      canonicalizeJsonForCompare(JSON.parse(stored)) ===
      canonicalizeJsonForCompare(JSON.parse(sent))
    )
  } catch {
    return false
  }
}

const edgePreset = {
  name: "Edge Kubernetes",
  type: "cloud.kubernetes",
  plane: "EDGE_MTLS" as ExecutionPlane,
  zone: "",
  secret: "",
  inbound: "",
  config: JSON.stringify(
    {
      cluster_name: "",
      namespaces: [],
      auth_mode: "in_cluster_service_account",
    },
    null,
    2,
  ),
}

const controlPlane = {
  plane: "CONTROL_PLANE" as ExecutionPlane,
  zone: "",
  secret: "",
  inbound: "",
}

const connectorPresets = {
  "Kubernetes SID Preset": edgePreset,
  "Control Plane Preset": {
    ...controlPlane,
    name: "Control-plane telemetry",
    type: "observability.prometheus-alertmanager",
    config: JSON.stringify({ endpoint_url: "" }, null, 2),
  },
  "Namespace orders": {
    ...controlPlane,
    name: "Kubernetes namespace orders",
    type: "cloud.kubernetes",
    config: JSON.stringify(
      {
        catalog_keys: ["k8s.namespace.provision"],
        cluster_name: "",
        namespaces: ["argocd"],
        api_server_url: "",
        auth_mode: "kubeconfig_bearer_secret",
        cluster_secret_store: "",
        argo_namespace: "argocd",
        argo_project: "",
        argo_repo_url: "",
        argo_revision: "",
        argo_path: "",
      },
      null,
      2,
    ),
  },
  "Webhook orders": {
    ...controlPlane,
    name: "Catalog webhook",
    type: "catalog.webhook",
    config: JSON.stringify({ catalog_keys: [""], endpoint_url: "" }, null, 2),
  },
}

export function ConnectorForm({
  headingId,
  tenantId,
  draft,
  announce,
  saved,
}: FormProps) {
  const planeId = useId()
  const [input, setInput] = useState(edgePreset)
  const [error, setError] = useState("")
  const [revision, reset] = useState(0)
  const commands = useCommandAttempts(tenantId)
  const pending = commands.pending("register")
  const edge = input.plane === "EDGE_MTLS"
  const kube = input.type.trim() === "cloud.kubernetes"
  const config = readScope(input.type, input.plane, input.config)
  const secretProblem = bindingSecretError(
    tenantId,
    input.plane,
    input.secret,
    !!config.local,
  )
  function edit() {
    draft.edit()
    setError("")
  }
  function preset(next: typeof edgePreset) {
    edit()
    setInput(next)
    reset((n) => n + 1)
    announce(
      "Loaded " + next.name + " settings. Review the scope before registering.",
    )
  }
  function field(key: Exclude<keyof typeof input, "plane">) {
    return {
      value: input[key],
      announce,
      onChange: (value: string) =>
        setInput((current) => ({ ...current, [key]: value })),
    }
  }
  async function register(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const form = e.currentTarget
    if (!tenantId || pending || !form.reportValidity()) return
    setError("")
    try {
      const binding = await commands.run(
        "register",
        {
          tenantId,
          connectorType: input.type.trim(),
          name: input.name.trim(),
          executionPlane: input.plane,
          edgeZone: edge ? input.zone.trim() : "",
          secretRefUri: input.secret.trim(),
          inboundHmacRef: input.inbound.trim(),
          configPayloadJson: input.config.trim(),
        },
        async (body, signal) => {
          const { binding } = await runWithResilientRpc(
            "ConnectorService.RegisterConnectorBinding",
            (c, rpcSignal) =>
              c.connector.registerConnectorBinding(body, { signal: rpcSignal }),
            signal,
          )
          if (
            !binding?.id ||
            binding.tenantId !== tenantId ||
            !binding.enabled ||
            binding.version !== 1n ||
            binding.name !== body.name ||
            binding.connectorType !== body.connectorType ||
            binding.executionPlane !== body.executionPlane ||
            binding.edgeZone !== body.edgeZone ||
            binding.secretRefUri !== body.secretRefUri ||
            binding.inboundHmacRef !== body.inboundHmacRef ||
            !sameConfig(binding.configPayloadJson, body.configPayloadJson)
          )
            throw new Error(
              "The server did not confirm this tenant’s binding. Retry with the same settings.",
            )
          return binding
        },
      )
      if (!binding) return
      form.reset()
      draft.confirm(binding.id, "Registered " + binding.name + ".")
      setInput(edgePreset)
      reset((n) => n + 1)
      announce("Registered " + binding.name)
      await saved(binding.id)
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Connector registration failed. Review the values and retry.",
      )
    }
  }
  return (
    <section {...stylex.props(ui.panel)}>
      <div {...stylex.props(ui.panelHeader)}>
        <h2 id={headingId} tabIndex={-1} {...stylex.props(ui.heading)}>
          Register a connector
        </h2>
      </div>
      <div {...stylex.props(ui.buttonRow)}>
        {Object.entries(connectorPresets).map(([label, settings]) => (
          <Button
            key={label}
            compact
            disabled={!tenantId || pending}
            onClick={() => preset(settings)}
          >
            {label}
          </Button>
        ))}
      </div>
      <form
        onChange={edit}
        onSubmit={register}
        aria-busy={pending}
        {...stylex.props(ui.formStack)}
      >
        <fieldset
          key={revision}
          disabled={!tenantId || pending}
          aria-label="Connector settings"
          {...stylex.props(ui.formStack, styles.fields)}
        >
          <ValidatedField label="Binding Name" {...field("name")} />
          <ValidatedField label="Connector Type" {...field("type")} />
          <label htmlFor={planeId} {...stylex.props(ui.label)}>
            Execution Plane
            <select
              id={planeId}
              value={input.plane}
              onChange={(e) =>
                setInput({ ...input, plane: e.target.value as ExecutionPlane })
              }
              {...stylex.props(ui.field, ui.full)}
            >
              <option value="EDGE_MTLS">Edge worker (EDGE_MTLS)</option>
              <option value="CONTROL_PLANE">
                Control plane (CONTROL_PLANE)
              </option>
            </select>
          </label>
          {edge && (
            <ValidatedField
              label="SPIFFE Edge Zone"
              placeholder="e.g. eu-west-1"
              {...field("zone")}
            />
          )}
          <ValidatedField
            label="Discovery &amp; Remediation Scope JSON"
            kind="json"
            hint={
              input.type.trim() === "catalog.webhook"
                ? "List the exact blueprint keys in catalog_keys. The HTTPS endpoint must confirm each order and support rollback."
                : kube && !edge && config.catalog
                  ? "Add the allowed target namespaces alongside the Argo CD namespace. An empty list permits all accessible namespaces. Use a dedicated project and a repository revision you trust."
                  : kube
                    ? "Enter the destination cluster and allowed namespaces. An empty list allows all namespaces accessible to the credential."
                    : "Use connector settings only. Keep credentials in the secret store."
            }
            problem={config.problem}
            {...field("config")}
          />
          <ValidatedField
            label="Secret Reference URI"
            optional={!!config.local}
            hint={
              config.local
                ? "The edge worker uses its local service account. Leave this field blank."
                : edge
                  ? "Use an edge secret or a reference for this tenant."
                  : "Use a reference under openbao://tenants/" +
                    (tenantId || "<tenant-id>") +
                    "/"
            }
            placeholder={
              edge && !config.local ? "edge-secret://cluster-token" : undefined
            }
            problem={secretProblem}
            {...field("secret")}
          />
          <ValidatedField
            label="Inbound Webhook HMAC Secret Reference"
            optional
            hint={
              "To verify incoming webhooks, reference a key under openbao://tenants/" +
              (tenantId || "<tenant-id>") +
              "/"
            }
            problem={secretError(tenantId, input.inbound)}
            {...field("inbound")}
          />
        </fieldset>
        {error && <InlineAlert tone="error" message={error} />}
        {draft.confirmation && !pending && !error && (
          <InlineAlert tone="healthy" message={draft.confirmation} />
        )}
        <div>
          <Button
            type="submit"
            variant="primary"
            disabled={!tenantId || pending}
          >
            {pending ? "Registering…" : "Register Connector Binding"}
          </Button>
        </div>
      </form>
    </section>
  )
}

const emptySubscription = {
  api: "TMF621",
  url: "",
  eventType: "",
  filter: "",
  secret: "",
}

export function SubscriptionForm({
  headingId,
  tenantId,
  draft,
  announce,
  saved,
}: FormProps) {
  const apiId = useId()
  const eventId = useId()
  const [input, setInput] = useState(emptySubscription)
  const events = webhookEvents(input.api)
  const single = events.length === 1 ? events[0] : undefined
  const [error, setError] = useState("")
  const commands = useCommandAttempts(tenantId)
  const pending = commands.pending("subscribe")
  function edit() {
    draft.edit()
    setError("")
  }
  async function register(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const form = e.currentTarget
    if (!tenantId || pending || !form.reportValidity()) return
    setError("")
    try {
      const subscription = await commands.run(
        "subscribe",
        {
          tenantId,
          tmfApiCode: input.api,
          callbackUrl: input.url.trim(),
          queryFilter: eventQuery(input.eventType, input.filter),
          hmacSecretRefUri: input.secret.trim(),
        },
        async (body, signal) => {
          const { subscription } = await runWithResilientRpc(
            "EventHubService.RegisterHubSubscription",
            (c, rpcSignal) =>
              c.eventHub.registerHubSubscription(body, { signal: rpcSignal }),
            signal,
          )
          if (
            !subscription?.id ||
            subscription.tenantId !== tenantId ||
            !subscription.active ||
            subscription.tmfApiCode !== body.tmfApiCode ||
            subscription.callbackUrl !== body.callbackUrl ||
            subscription.queryFilter !== body.queryFilter
          )
            throw new Error(
              "The server did not confirm this tenant’s subscription. Retry with the same settings.",
            )
          return subscription
        },
      )
      if (!subscription) return
      form.reset()
      draft.confirm(subscription.id, "Webhook registered.")
      setInput(emptySubscription)
      announce("Registered webhook for " + subscription.tmfApiCode)
      await saved(subscription.id)
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Webhook registration failed. Review the values and retry.",
      )
    }
  }
  return (
    <section {...stylex.props(ui.panel)}>
      <div {...stylex.props(ui.panelHeader)}>
        <h2 id={headingId} tabIndex={-1} {...stylex.props(ui.heading)}>
          Register a webhook
        </h2>
      </div>
      <form
        onChange={edit}
        onSubmit={register}
        aria-busy={pending}
        {...stylex.props(ui.formStack)}
      >
        <fieldset
          disabled={!tenantId || pending}
          aria-label="Webhook settings"
          {...stylex.props(ui.formStack, styles.fields)}
        >
          <label htmlFor={apiId} {...stylex.props(ui.label)}>
            Event source
            <select
              id={apiId}
              aria-describedby={single ? eventId : undefined}
              value={input.api}
              onChange={(e) =>
                setInput({ ...input, api: e.target.value, eventType: "" })
              }
              {...stylex.props(ui.field, ui.full)}
            >
              {hubApis.map(({ code, name }) => (
                <option value={code} key={code}>
                  {name} · {code}
                </option>
              ))}
            </select>
          </label>
          {single ? (
            <p id={eventId} {...stylex.props(ui.meta)}>
              Event type · {single.label}
            </p>
          ) : (
            <label htmlFor={eventId} {...stylex.props(ui.label)}>
              Event type
              <select
                id={eventId}
                value={input.eventType}
                onChange={(e) =>
                  setInput({ ...input, eventType: e.target.value })
                }
                {...stylex.props(ui.field, ui.full)}
              >
                <option value="">All event types</option>
                {events.map(({ type, label }) => (
                  <option key={type} value={type}>
                    {label}
                  </option>
                ))}
              </select>
            </label>
          )}
          <ValidatedField
            label="Event data contains"
            optional
            hint="Match text anywhere in the JSON data, ignoring case. Leave blank to skip the text filter."
            value={input.filter}
            onChange={(filter) => setInput({ ...input, filter })}
            announce={announce}
          />
          <ValidatedField
            label="HTTPS Callback URL"
            kind="url"
            placeholder="https://events.example.com/tickets"
            hint="New events will be sent to this address. Verify the receiving service belongs to the intended tenant."
            value={input.url}
            onChange={(url) => setInput({ ...input, url })}
            announce={announce}
            problem={callbackError(input.url)}
          />
          <ValidatedField
            label="HMAC Signing Secret Reference"
            optional
            hint={
              "Leave blank for unsigned deliveries, or reference a signing key under openbao://tenants/" +
              (tenantId || "<tenant-id>") +
              "/"
            }
            value={input.secret}
            onChange={(secret) => setInput({ ...input, secret })}
            announce={announce}
            problem={secretError(tenantId, input.secret)}
          />
        </fieldset>
        {error && <InlineAlert tone="error" message={error} />}
        {draft.confirmation && !pending && !error && (
          <InlineAlert tone="healthy" message={draft.confirmation} />
        )}
        <div>
          <Button
            type="submit"
            variant="primary"
            disabled={!tenantId || pending}
          >
            {pending ? "Registering…" : "Register Hub Subscription"}
          </Button>
        </div>
      </form>
    </section>
  )
}
