import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";

export const AuthCallbackPage: React.FC = () => {
  const { setSessionTokens } = useAuth();
  const navigate = useNavigate();
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const hash = window.location.hash.replace(/^#/, "");
    const search = new URLSearchParams(window.location.search);
    const errParam = search.get("error");
    if (errParam) {
      setError(`GitHub sign-in error: ${errParam}`);
      return;
    }
    const params = new URLSearchParams(hash);
    const accessToken = params.get("access_token");
    const refreshToken = params.get("refresh_token");
    if (!accessToken || !refreshToken) {
      setError("Sign-in callback did not include session tokens. Please try again.");
      return;
    }
    // Immediately clear token fragment from address bar
    window.history.replaceState(null, "", window.location.pathname);
    (async () => {
      await setSessionTokens(accessToken, refreshToken);
      navigate("/", { replace: true });
    })();
  }, [navigate, setSessionTokens]);

  return (
    <div className="centered-page">
      <div className="card">
        <h2>Completing Sign-in...</h2>
        {error ? (
          <>
            <div className="alert alert-error">{error}</div>
            <button type="button" className="btn" onClick={() => navigate("/login")}>
              Back to Sign in
            </button>
          </>
        ) : (
          <p className="muted">Verifying your CodeShield session...</p>
        )}
      </div>
    </div>
  );
};
