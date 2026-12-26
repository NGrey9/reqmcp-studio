import type { LicenseStatus } from "./types";

export const DEFAULT_POLAR_ORGANIZATION_ID = "dec0b75b-9869-4367-b52f-c90953d40fde";
export const POLAR_ORGANIZATION_SLUG = "ngrey9-studio";
export const POLAR_INDIE_PRO_PRODUCT_ID = "64ebc687-cb3e-4521-b8bd-a2f092789e53";
export const POLAR_TEAM_CI_PRODUCT_ID = "a89c41f5-bc05-4693-bab3-49bea8026cab";
export const POLAR_INDIE_PRO_CHECKOUT_URL =
  "https://buy.polar.sh/polar_cl_h5maDK7K2JyWm8ktN55I0OWttdWpZ0AmDSzwc0XtGQt";
export const POLAR_TEAM_CI_CHECKOUT_URL =
  "https://buy.polar.sh/polar_cl_TtNUjskS84qjLJT0QkDkOc2zecuk8UCSAyBel0FlSPy";

export interface PolarValidateOptions {
  licenseKey: string;
  organizationId?: string;
  apiBaseUrl?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

export function getFreeCoreLicenseStatus(): LicenseStatus {
  return {
    tier: "free-core",
    valid: true,
    message:
      "Free Core active forever: unlimited Git-native collections, Cursor/VSCodium/WSL, REST/GraphQL/MCP inspector & Thunder/Postman import.",
    coreAlwaysUnlocked: true
  };
}

export function maskLicenseKey(key: string): string {
  const trimmed = key.trim();
  if (trimmed.length <= 8) return "****";
  return `${trimmed.slice(0, 4)}...${trimmed.slice(-4)}`;
}

export async function validatePolarLicenseKey(
  options: PolarValidateOptions
): Promise<LicenseStatus> {
  const key = options.licenseKey.trim();
  const organizationId = (options.organizationId ?? DEFAULT_POLAR_ORGANIZATION_ID).trim();

  if (!key) {
    return getFreeCoreLicenseStatus();
  }
  if (!organizationId) {
    return {
      tier: "free-core",
      valid: false,
      keyPreview: maskLicenseKey(key),
      message: "Polar Organization ID is required to validate Pro/Team license keys. Free Core remains fully unlocked.",
      coreAlwaysUnlocked: true
    };
  }

  const baseUrl = (options.apiBaseUrl ?? "https://api.polar.sh").replace(/\/+$/, "");
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? 10_000);

  try {
    const response = await fetchFn(`${baseUrl}/v1/customer-portal/license-keys/validate`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json"
      },
      body: JSON.stringify({
        key,
        organization_id: organizationId
      }),
      signal: controller.signal
    });

    if (!response.ok) {
      return {
        tier: "free-core",
        valid: false,
        keyPreview: maskLicenseKey(key),
        message: `Polar.sh license validation returned HTTP ${response.status}. Free Core remains unlocked.`,
        coreAlwaysUnlocked: true
      };
    }

    const payload = (await response.json()) as {
      status?: string;
      expires_at?: string | null;
      benefit?: { description?: string };
      limit_activations?: number | null;
    };

    const isGranted = payload.status === "granted";
    const benefitDesc = (payload.benefit?.description ?? "").toLowerCase();
    const isTeamPrefix = key.toUpperCase().startsWith("REQMCP-TEAM-");
    const tier =
      !isGranted
        ? "free-core"
        : isTeamPrefix || benefitDesc.includes("team") || benefitDesc.includes("ci")
          ? "team-ci"
          : "indie-pro";

    return {
      tier,
      valid: isGranted,
      keyPreview: maskLicenseKey(key),
      ...(payload.expires_at ? { expiresAt: payload.expires_at } : {}),
      validatedAt: new Date().toISOString(),
      message: isGranted
        ? `License validated (${tier === "team-ci" ? "Team CI Unlimited" : "Indie Pro v1 Lifetime"}).`
        : `License status is "${String(payload.status)}". Free Core remains unlocked.`,
      coreAlwaysUnlocked: true
    };
  } catch (err) {
    return {
      tier: "free-core",
      valid: false,
      keyPreview: maskLicenseKey(key),
      message: `Unable to reach Polar.sh validation API (${err instanceof Error ? err.message : String(err)}). Free Core remains unlocked offline.`,
      coreAlwaysUnlocked: true
    };
  } finally {
    clearTimeout(timer);
  }
}
