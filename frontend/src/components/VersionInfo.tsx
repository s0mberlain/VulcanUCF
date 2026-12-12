import { useEffect, useState } from "react";
import { api, type BuildInfo, type UpdateStatus } from "../api";
import { t } from "../i18n";
import { fmtTime } from "../lib/format";

/** v1.2.0, or the version as given when it is not a number (an unknown build). */
function label(version: string): string {
  return /^\d/.test(version) ? `v${version}` : version;
}

const KIND_LABEL: Record<BuildInfo["kind"], string> = {
  release: t("Release"),
  development: t("Development build"),
  unknown: t("Version unknown"),
};

/** Admins: the update status, shared by the banner and the version panel. */
export function useUpdateStatus(enabled: boolean) {
  const [status, setStatus] = useState<UpdateStatus | null>(null);
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    api
      .updateStatus()
      .then((s) => live && setStatus(s))
      .catch(() => {
        /* the banner is a hint; a failed request must not disturb the page */
      });
    return () => {
      live = false;
    };
  }, [enabled]);
  return { status, setStatus };
}

/**
 * The running version at the bottom of the menu. A click opens the details: commit (linked to
 * GitHub), build time, and for admins whether a newer release exists, with "Check now".
 */
export function VersionLine({
  update,
  setUpdate,
}: {
  update: UpdateStatus | null;
  setUpdate?: (s: UpdateStatus) => void;
}) {
  const [info, setInfo] = useState<BuildInfo | null>(null);
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api
      .buildInfo()
      .then(setInfo)
      .catch(() => setInfo(null));
  }, []);
  if (!info) return null;
  const short = info.commit.slice(0, 7);
  const commitUrl =
    info.repo_url && /^[0-9a-f]{7,40}$/.test(info.commit) ? `${info.repo_url}/commit/${info.commit}` : null;
  // admins: a dot when there is something to look at
  const attention = !!update && (update.update_available || !!update.last_error);

  const checkNow = () => {
    setBusy(true);
    setError(null);
    api
      .checkForUpdate()
      .then((s) => setUpdate?.(s))
      .catch((e: Error) => setError(e.message))
      .finally(() => setBusy(false));
  };

  return (
    <div className="version-box">
      <button
        type="button"
        className="version-line"
        aria-expanded={open}
        aria-controls="version-panel"
        title={`${label(info.version)}${info.kind === "release" && short ? ` · ${short}` : ""} – ${t("Version details")}`}
        onClick={() => setOpen((x) => !x)}
      >
        <span className="mono">{label(info.version)}</span>
        {info.kind === "release" && short && <span className="mono version-commit">· {short}</span>}
        {attention && (
          <>
            <span className={"version-dot" + (update?.security ? " is-security" : "")} aria-hidden="true" />
            <span className="sr-only">
              {update?.update_available ? t("A newer version is available") : t("Couldn't check for updates")}
            </span>
          </>
        )}
      </button>
      {open && (
        <div id="version-panel" className="version-panel">
          <dl>
            <dt>{t("Version")}</dt>
            <dd className="mono">{label(info.version)}</dd>
            <dt>{t("Build type")}</dt>
            <dd>{KIND_LABEL[info.kind]}</dd>
            <dt>{t("Commit")}</dt>
            <dd className="mono">
              {commitUrl ? (
                <a href={commitUrl} target="_blank" rel="noreferrer noopener" title={info.commit}>
                  {short}
                </a>
              ) : (
                short || t("unknown")
              )}
            </dd>
            <dt>{t("Built")}</dt>
            <dd>{info.build_time ? fmtTime(info.build_time) : t("unknown")}</dd>
          </dl>
          {update && (
            <div className="version-update">
              <p>
                {!update.enabled
                  ? t("The update check is turned off.")
                  : update.update_available && update.latest
                    ? t("{version} is available.", { version: label(update.latest.version) })
                    : update.latest
                      ? t("Up to date.")
                      : update.last_error
                        ? ""
                        : t("Not checked yet.")}
              </p>
              {update.enabled && update.last_error && (
                <p className="version-error">
                  {t("Couldn't check for updates: {error}", { error: update.last_error })}
                </p>
              )}
              {update.enabled && (
                <p className="version-checked">
                  {update.last_check && t("Last checked {time}", { time: fmtTime(update.last_check) })}{" "}
                  <button type="button" className="link-btn" disabled={busy} onClick={checkNow}>
                    {busy ? t("Checking…") : t("Check now")}
                  </button>
                </p>
              )}
              {error && <p className="version-error">{error}</p>}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

const UPDATE_COMMANDS = `docker compose pull && docker compose up -d
# built from a checkout:
git pull && scripts/build.sh up -d`;

/** Admins: "a newer version is available", above every page until dismissed for that version. */
export function UpdateBanner({
  status,
  setStatus,
}: {
  status: UpdateStatus | null;
  setStatus: (s: UpdateStatus) => void;
}) {
  const [how, setHow] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!status?.update_available || !status.latest || status.dismissed) return null;
  const latest = status.latest;
  const dismiss = () => {
    setError(null);
    api
      .dismissUpdate(latest.version)
      .then(setStatus)
      .catch((e: Error) => setError(e.message));
  };
  const vars = { latest: label(latest.version), current: label(status.current.version) };
  return (
    <div
      className={"update-banner" + (status.security ? " is-security" : "")}
      role={status.security ? "alert" : "status"}
    >
      <div className="update-banner-text">
        <p className="update-banner-line">
          <strong>
            {status.security
              ? t("Security update: Vulcan UCF {latest} is available.", vars)
              : t("Vulcan UCF {latest} is available.", vars)}
          </strong>{" "}
          {status.security
            ? t("You run {current}. A newer release fixes a security problem; please update soon.", vars)
            : t("You run {current}.", vars)}
        </p>
        {how && (
          <>
            <pre className="update-commands">{UPDATE_COMMANDS}</pre>
            <span className="update-hint">{t("The database is migrated on start. Read the release notes first.")}</span>
          </>
        )}
        {error && <span className="version-error"> {error}</span>}
      </div>
      <div className="update-banner-actions">
        {latest.url && (
          <a className="btn btn-sm" href={latest.url} target="_blank" rel="noreferrer noopener">
            {t("Release notes")}
          </a>
        )}
        <button type="button" className="btn btn-sm" aria-expanded={how} onClick={() => setHow((x) => !x)}>
          {t("How to update")}
        </button>
        {!status.security && (
          <button type="button" className="btn btn-sm" onClick={dismiss}>
            {t("Dismiss")}
          </button>
        )}
      </div>
    </div>
  );
}
