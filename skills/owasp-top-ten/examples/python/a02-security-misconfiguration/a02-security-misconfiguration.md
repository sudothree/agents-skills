# A02 Python Example: Security Misconfiguration

## Vulnerable

```python
app = Flask(__name__)
app.config["DEBUG"] = True
CORS(app, resources={r"/*": {"origins": "*"}}, supports_credentials=True)

@app.errorhandler(Exception)
def handle_error(err: Exception):
    return jsonify(error=str(err), traceback=traceback.format_exc()), 500

@app.get("/debug/config")
def debug_config():
    return jsonify({key: str(value) for key, value in app.config.items()})
```

## Fixed

```python
cfg = Config.from_env()

app = Flask(__name__)
app.config.update(DEBUG=cfg.debug)
CORS(
    app,
    resources={r"/*": {"origins": cfg.allowed_origins}},
    supports_credentials=True,
)

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["Strict-Transport-Security"] = (
        "max-age=31536000; includeSubDomains"
    )
    return response

if cfg.debug:
    @app.get("/debug/config")
    def debug_config():
        if not is_admin(g.user):
            return jsonify(error="not found"), 404
        return jsonify(cfg.safe_fields())

@app.errorhandler(Exception)
def handle_error(err: Exception):
    request_id = g.request_id
    app.logger.exception("unhandled error", extra={"request_id": request_id})
    return jsonify(error="internal error", request_id=request_id), 500
```

## Why it is fixed

Debug routes exist only when configuration enables them and require admin access. CORS allows only configured origins and never combines a wildcard with credentials. Security headers apply to every response through one hook. The error handler logs the detail server-side and returns a generic body with a correlation ID when debugging is off.

## Test idea

Send requests for a failing route and a control route. Assert both carry the security headers, the failing response contains no stack trace or path, and an unknown origin receives no `Access-Control-Allow-Origin` echo.
