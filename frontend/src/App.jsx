import { useState } from "react";

const API_PATH = "/api/v1/crawler/inspect/";

function prettyLabel(value) {
  return value
    .replaceAll("_", " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function StatusPill({ value }) {
  const tone =
    value === "done" || value === "found" || value === "verified"
      ? "success"
      : value === "failed" || value === "error" || value === "blocked"
        ? "danger"
        : "neutral";

  return <span className={`status-pill status-pill--${tone}`}>{prettyLabel(value)}</span>;
}

function ResultCard({ label, value, note }) {
  return (
    <article className="result-card">
      <span className="result-card__label">{label}</span>
      <strong className="result-card__value">{value}</strong>
      {note && <span className="result-card__note">{note}</span>}
    </article>
  );
}

function DataSection({ title, data }) {
  if (!data) return null;

  return (
    <details className="data-section">
      <summary>
        <span>{title}</span>
        {data.status && <StatusPill value={data.status} />}
      </summary>
      <pre>{JSON.stringify(data, null, 2)}</pre>
    </details>
  );
}

function formatValue(value, fallback = "Not available") {
  if (value === null || value === undefined || value === "") return fallback;
  return String(value);
}

function App() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleSubmit(event) {
    event.preventDefault();
    const submittedUrl = url.trim();
    if (!submittedUrl || loading) return;

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const response = await fetch(API_PATH, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: submittedUrl }),
      });

      let payload;
      try {
        payload = await response.json();
      } catch {
        throw new Error("The server returned an unreadable response. Check that the crawler API is running.");
      }

      if (!response.ok) {
        throw new Error(
          payload?.error?.message ||
            payload?.detail ||
            `Inspection failed with HTTP ${response.status}.`,
        );
      }

      setResult(payload);
    } catch (requestError) {
      setError(
        requestError instanceof TypeError
          ? "Could not reach the crawler API. Start the Django server and try again."
          : requestError.message,
      );
    } finally {
      setLoading(false);
    }
  }

  const policyEntries = Object.entries(result?.crawl?.policies || {});
  const redirectCount = result?.redirect?.redirect_count;
  const pagesCrawled = result?.crawl?.pages_crawled;

  return (
    <main className="app-shell">
      <header className="topbar">
        <a className="brand" href="/" aria-label="Crawler home">
          <span className="brand__mark" aria-hidden="true">
            <svg viewBox="0 0 32 32" fill="none">
              <circle cx="13.5" cy="13.5" r="8" stroke="currentColor" strokeWidth="2.5" />
              <path d="m19.5 19.5 6 6M10 13.5h7m-3.5-3.5v7" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" />
            </svg>
          </span>
          <span>crawl<span className="brand__accent">check</span></span>
        </a>
        <span className="topbar__tag">MERCHANT WEBSITE INSPECTION</span>
      </header>

      <section className="hero">
        <div className="hero__eyebrow"><span /> WEBSITE INTELLIGENCE</div>
        <h1>Know what’s behind<br />the <span>website.</span></h1>
        <p>Run a quick, in-depth inspection of a merchant’s website and get the details that matter.</p>

        <form className="inspect-form" onSubmit={handleSubmit}>
          <label className="sr-only" htmlFor="website-url">Website URL</label>
          <svg className="inspect-form__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <circle cx="11" cy="11" r="7" stroke="currentColor" strokeWidth="1.7" />
            <path d="m16 16 4 4" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />
          </svg>
          <input
            id="website-url"
            type="text"
            inputMode="url"
            autoComplete="url"
            placeholder="Enter a website, e.g. example.com"
            value={url}
            onChange={(event) => setUrl(event.target.value)}
            disabled={loading}
            required
          />
          <button type="submit" disabled={loading || !url.trim()}>
            {loading ? (
              <>
                <span className="spinner" aria-hidden="true" />
                Inspecting
              </>
            ) : (
              <>
                Inspect website
                <span aria-hidden="true">→</span>
              </>
            )}
          </button>
        </form>
        <p className="hero__hint">Inspections can take a minute or two. Results are not stored.</p>
      </section>

      {error && (
        <div className="message message--error" role="alert">
          <span className="message__icon" aria-hidden="true">!</span>
          <div><strong>Inspection couldn’t be completed</strong><p>{error}</p></div>
        </div>
      )}

      {loading && (
        <div className="message message--loading" role="status" aria-live="polite">
          <span className="spinner spinner--dark" aria-hidden="true" />
          <div>
            <strong>Inspecting {url.trim()}</strong>
            <p>Checking domain records, redirects, and website content. This may take a little while.</p>
          </div>
        </div>
      )}

      {result && (
        <section className="report" aria-live="polite">
          <div className="report__heading">
            <div>
              <p className="section-eyebrow">INSPECTION REPORT</p>
              <h2>{formatValue(result.domain, result.input_url)}</h2>
              <a className="report__url" href={result.normalized_url} target="_blank" rel="noreferrer">
                {result.normalized_url} <span aria-hidden="true">↗</span>
              </a>
            </div>
            <StatusPill value={result.status || "unknown"} />
          </div>

          {result.failure_reason && (
            <div className="message message--error report__failure" role="status">
              <span className="message__icon" aria-hidden="true">!</span>
              <div><strong>Inspection stopped</strong><p>{result.failure_reason}</p></div>
            </div>
          )}

          <div className="result-grid">
            <ResultCard label="Redirects" value={formatValue(redirectCount, "Unknown")} note={result.redirect?.status && prettyLabel(result.redirect.status)} />
            <ResultCard label="Pages crawled" value={formatValue(pagesCrawled, "Unknown")} note={result.crawl?.status && prettyLabel(result.crawl.status)} />
            <ResultCard label="Policy pages" value={String(policyEntries.filter(([, policy]) => policy.status === "verified").length)} note="Content verified" />
            <ResultCard label="Technologies" value={String(result.tech_stack?.technologies?.length ?? 0)} note="Detected on site" />
          </div>

          {policyEntries.length > 0 && (
            <section className="report-block">
              <div className="report-block__heading">
                <div><p className="section-eyebrow">CONTENT CHECK</p><h3>Policy pages</h3></div>
                <span className="report-block__count">{policyEntries.length} checked</span>
              </div>
              <div className="policy-list">
                {policyEntries.map(([name, policy]) => (
                  <div className="policy-row" key={name}>
                    <span className={`policy-row__dot policy-row__dot--${policy.status === "verified" ? "good" : "muted"}`} />
                    <span className="policy-row__name">{prettyLabel(name)}</span>
                    <StatusPill value={policy.status || "unknown"} />
                  </div>
                ))}
              </div>
            </section>
          )}

          <section className="report-block">
            <div className="report-block__heading">
              <div><p className="section-eyebrow">FULL RESULTS</p><h3>Inspection details</h3></div>
            </div>
            <div className="data-sections">
              <DataSection title="Redirect chain" data={result.redirect} />
              <DataSection title="Domain registration" data={result.whois} />
              <DataSection title="DNS records" data={result.dns} />
              <DataSection title="SSL certificate" data={result.ssl} />
              <DataSection title="Subdomains" data={result.subdomains} />
              <DataSection title="Website crawl" data={result.crawl} />
              <DataSection title="Technology stack" data={result.tech_stack} />
              <DataSection title="Robots.txt" data={result.robots_txt} />
              <details className="data-section">
                <summary><span>Complete JSON response</span></summary>
                <pre>{JSON.stringify(result, null, 2)}</pre>
              </details>
            </div>
          </section>
        </section>
      )}

      {!result && !loading && !error && (
        <section className="empty-state" aria-label="What the crawler checks">
          <div className="empty-state__top">
            <div className="empty-state__icon" aria-hidden="true">
              <svg viewBox="0 0 48 48" fill="none">
                <rect x="7" y="9" width="34" height="29" rx="4" stroke="currentColor" strokeWidth="1.7" />
                <path d="M7 17h34M14 13h.01M18 13h.01m9 10-5 5m0-5 5 5" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />
              </svg>
            </div>
            <div><h2>One URL. The full picture.</h2><p>Enter a website above to get started.</p></div>
          </div>
          <div className="feature-list">
            <span><i>01</i> Domain &amp; DNS</span>
            <span><i>02</i> Redirects &amp; SSL</span>
            <span><i>03</i> Policy pages</span>
            <span><i>04</i> Tech stack</span>
          </div>
        </section>
      )}

      <footer className="footer">
        <span>Private by design. Inspections run on demand and aren’t saved.</span>
        <span>CRAWLCHECK <span aria-hidden="true">·</span> LOCAL DEMO</span>
      </footer>
    </main>
  );
}

export default App;
