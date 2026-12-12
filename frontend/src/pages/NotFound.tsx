import { Link } from "react-router-dom";
import { PageHelp } from "../components/HelpTip";
import { JUMP_KEY } from "../components/RuleJump";
import { t } from "../i18n";

/** An address that leads nowhere: the way home, and the two usual ways to find something. */
export default function NotFound() {
  return (
    <>
      <header className="page-header">
        <h1>
          {t("Page not found")}
          <PageHelp />
        </h1>
      </header>
      <div className="empty">
        <p>{t("This page does not exist. The link may be old, or the item was deleted.")}</p>
        <p className="muted small">
          {t("Looking for a rule? Press {key} on any page and type its ID or name.", { key: JUMP_KEY })}
        </p>
        <div className="row-actions">
          <Link to="/" className="btn btn-primary">
            {t("Go to Home")}
          </Link>
          <Link to="/usecases" className="btn">
            {t("Browse use cases")}
          </Link>
          <Link to="/help" className="btn">
            {t("Search the help")}
          </Link>
        </div>
      </div>
    </>
  );
}
