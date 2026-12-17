"""Serve the app behind a path-stripping reverse proxy (e.g. ``tailscale funnel
--set-path /wakeboard``). The proxy removes the prefix from requests; this middleware
puts it back on everything the app emits: Location headers, cookie paths and
root-relative URLs in HTML attributes."""
import re

_ATTR = re.compile(rb'''((?:href|src|action|formaction|hx-(?:get|post|put|patch|delete))\s*=\s*["'])/(?!/)''')


def normalize(prefix: str | None) -> str:
    p = (prefix or "").strip().strip("/")
    return f"/{p}" if p else ""


class BasePathMiddleware:
    def __init__(self, app, prefix: str):
        self.app = app
        self.prefix = normalize(prefix)
        self._pb = self.prefix.encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not self.prefix:
            return await self.app(scope, receive, send)
        # Tolerate callers that do not strip the prefix.
        # Pages read the prefix from here (data-base), so it can never disagree with ours.
        scope = dict(scope, wakeboard_base=self.prefix)
        path = scope["path"]
        if path == self.prefix or path.startswith(self.prefix + "/"):
            scope = dict(scope, path=path[len(self.prefix):] or "/")
            if scope.get("raw_path"):
                scope["raw_path"] = scope["raw_path"][len(self._pb):] or b"/"

        state: dict = {}

        async def wrapped(message):
            if message["type"] == "http.response.start":
                headers = []
                for k, v in message["headers"]:
                    lk = k.lower()
                    if lk == b"location" and v.startswith(b"/") and not v.startswith(b"//"):
                        v = self._pb + v
                    elif lk == b"set-cookie":
                        v = re.sub(rb"(?i);\s*path=/", b"; Path=" + self._pb, v)
                    headers.append((k, v))
                is_html = any(k.lower() == b"content-type" and b"text/html" in v for k, v in headers)
                state["html"] = is_html
                state["start"] = dict(message, headers=headers)
                state["body"] = []
                if not is_html:
                    await send(state["start"])
                return
            if not state.get("html"):
                return await send(message)
            state["body"].append(message.get("body", b""))
            if message.get("more_body"):
                return
            body = _ATTR.sub(rb"\1" + self._pb + b"/", b"".join(state["body"]))
            hdrs = [(k, v) for k, v in state["start"]["headers"] if k.lower() != b"content-length"]
            hdrs.append((b"content-length", str(len(body)).encode()))
            await send(dict(state["start"], headers=hdrs))
            await send({"type": "http.response.body", "body": body})

        await self.app(scope, receive, wrapped)
