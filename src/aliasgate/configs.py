"""Minimal real-proxy configurations used by the local harness."""

from __future__ import annotations

from dataclasses import dataclass

from .constants import TRUSTED_USER


@dataclass(frozen=True)
class ProxySpec:
    id: str
    implementation: str
    version: str
    variant: str
    kind: str  # caddy | traefik (host binaries), nginx | haproxy | apache (container)
    asset_key: str | None = None
    expected_underscores: tuple[str, ...] = ()
    underscores_on: bool = False
    restrict_delete: bool = False
    alias_delete: bool = False

    @property
    def is_container(self) -> bool:
        return self.kind in {"nginx", "haproxy", "apache"}


PROXY_SPECS: tuple[ProxySpec, ...] = (
    ProxySpec(
        id="caddy-2.11.3-default",
        implementation="caddy",
        version="2.11.3",
        variant="default",
        kind="caddy",
        asset_key="caddy-2.11.3",
    ),
    ProxySpec(
        id="caddy-2.11.4-default",
        implementation="caddy",
        version="2.11.4",
        variant="default",
        kind="caddy",
        asset_key="caddy-2.11.4",
    ),
    ProxySpec(
        id="caddy-2.11.9-balanced",
        implementation="caddy",
        version="2.11.9",
        variant="expected-underscore-legit",
        kind="caddy",
        asset_key="caddy-2.11.9",
        expected_underscores=("X_Legit_Trace",),
    ),
    ProxySpec(
        id="nginx-1.28.3-default",
        implementation="nginx",
        version="1.28.3",
        variant="default",
        kind="nginx",
    ),
    ProxySpec(
        id="nginx-1.28.3-underscores-on",
        implementation="nginx",
        version="1.28.3",
        variant="underscores_in_headers-on",
        kind="nginx",
        underscores_on=True,
    ),
    ProxySpec(
        id="haproxy-3.2.31-default",
        implementation="haproxy",
        version="3.2.31",
        variant="default",
        kind="haproxy",
    ),
    ProxySpec(
        id="haproxy-3.2.31-restrict-delete",
        implementation="haproxy",
        version="3.2.31",
        variant="http-restrict-req-hdr-names-delete",
        kind="haproxy",
        restrict_delete=True,
    ),
    ProxySpec(
        id="apache-2.4.72-default",
        implementation="apache",
        version="2.4.72",
        variant="default",
        kind="apache",
    ),
    ProxySpec(
        id="traefik-3.6.25-default",
        implementation="traefik",
        version="3.6.25",
        variant="default",
        kind="traefik",
        asset_key="traefik-3.6.25",
    ),
    ProxySpec(
        id="traefik-3.7.23-alias-delete",
        implementation="traefik",
        version="3.7.23",
        variant="aliasHeadersStrategy-delete",
        kind="traefik",
        asset_key="traefik-3.7.23",
        alias_delete=True,
    ),
)


def caddy_reverse_proxy_config(
    listen_port: int,
    backend_port: int,
    auth_port: int,
    expected_underscores: tuple[str, ...] = (),
) -> str:
    allow = ""
    if expected_underscores:
        allow = (
            "\tservers {\n"
            f"\t\texpected_underscore_headers {' '.join(expected_underscores)}\n"
            "\t}\n"
        )
    return (
        "{\n"
        "\tadmin off\n"
        "\tauto_https off\n"
        f"{allow}"
        "}\n"
        f":{listen_port} {{\n"
        "\tbind 127.0.0.1\n"
        "\tforward_auth 127.0.0.1:" + str(auth_port) + " {\n"
        "\t\turi /auth\n"
        "\t\tcopy_headers Remote-User Remote-Groups\n"
        "\t}\n"
        f"\treverse_proxy 127.0.0.1:{backend_port}\n"
        "}\n"
    )


def caddy_php_fastcgi_config(
    listen_port: int,
    app_dir: str,
    auth_port: int,
    fcgi_port: int,
    expected_underscores: tuple[str, ...] = (),
    copy_headers: tuple[str, ...] = ("Remote-User", "Remote-Groups"),
) -> str:
    allow = ""
    if expected_underscores:
        allow = (
            "\tservers {\n"
            f"\t\texpected_underscore_headers {' '.join(expected_underscores)}\n"
            "\t}\n"
        )
    return (
        "{\n"
        "\tadmin off\n"
        "\tauto_https off\n"
        f"{allow}"
        "}\n"
        f":{listen_port} {{\n"
        "\tbind 127.0.0.1\n"
        f"\troot * {app_dir}\n"
        f"\tforward_auth 127.0.0.1:{auth_port} {{\n"
        "\t\turi /auth\n"
        f"\t\tcopy_headers {' '.join(copy_headers)}\n"
        "\t}\n"
        f"\tphp_fastcgi 127.0.0.1:{fcgi_port}\n"
        "}\n"
    )


def traefik_static_config(
    listen_port: int,
    dynamic_path: str,
    alias_delete: bool = False,
) -> str:
    strategy = "      aliasHeadersStrategy: delete\n" if alias_delete else ""
    return (
        "entryPoints:\n"
        "  web:\n"
        f'    address: "127.0.0.1:{listen_port}"\n'
        "    http:\n"
        f"{strategy}"
        "providers:\n"
        "  file:\n"
        f'    filename: "{dynamic_path}"\n'
        "    watch: false\n"
        "log:\n"
        "  level: ERROR\n"
    )


def traefik_dynamic_config(backend_host: str, backend_port: int) -> str:
    return (
        "http:\n"
        "  routers:\n"
        "    r:\n"
        '      rule: "PathPrefix(`/`)"\n'
        "      service: s\n"
        "      middlewares:\n"
        "        - ident\n"
        "  services:\n"
        "    s:\n"
        "      loadBalancer:\n"
        "        servers:\n"
        f'          - url: "http://{backend_host}:{backend_port}"\n'
        "  middlewares:\n"
        "    ident:\n"
        "      headers:\n"
        "        customRequestHeaders:\n"
        f'          Remote-User: "{TRUSTED_USER}"\n'
        '          Remote-Groups: ""\n'
    )


def nginx_config(backend_host: str, backend_port: int, underscores_on: bool = False) -> str:
    underscore_line = "  underscores_in_headers on;\n" if underscores_on else ""
    return (
        "worker_processes 1;\n"
        "daemon off;\n"
        "pid /tmp/nginx.pid;\n"
        "error_log /dev/stderr warn;\n"
        "events { worker_connections 128; }\n"
        "http {\n"
        "  access_log off;\n"
        "  client_body_temp_path /tmp/nginx-body;\n"
        "  proxy_temp_path /tmp/nginx-proxy;\n"
        "  fastcgi_temp_path /tmp/nginx-fastcgi;\n"
        "  uwsgi_temp_path /tmp/nginx-uwsgi;\n"
        "  scgi_temp_path /tmp/nginx-scgi;\n"
        f"{underscore_line}"
        "  server {\n"
        "    listen 8080;\n"
        "    server_name _;\n"
        "    location / {\n"
        f"      proxy_pass http://{backend_host}:{backend_port};\n"
        "      proxy_http_version 1.1;\n"
        '      proxy_set_header Connection "";\n'
        "      proxy_set_header Host $host;\n"
        f'      proxy_set_header Remote-User "{TRUSTED_USER}";\n'
        '      proxy_set_header Remote-Groups "";\n'
        "    }\n"
        "  }\n"
        "}\n"
    )


def haproxy_config(
    backend_host: str,
    backend_port: int,
    restrict_delete: bool = False,
) -> str:
    restrict_line = "  option http-restrict-req-hdr-names delete\n" if restrict_delete else ""
    return (
        "global\n"
        "  maxconn 64\n"
        "defaults\n"
        "  mode http\n"
        "  timeout connect 2s\n"
        "  timeout client 10s\n"
        "  timeout server 10s\n"
        f"{restrict_line}"
        "frontend fe\n"
        "  bind 0.0.0.0:8080\n"
        "  http-request del-header Remote-User\n"
        "  http-request del-header Remote-Groups\n"
        f'  http-request set-header Remote-User "{TRUSTED_USER}"\n'
        "  default_backend be\n"
        "backend be\n"
        f"  server s1 {backend_host}:{backend_port}\n"
    )


def apache_config(backend_host: str, backend_port: int) -> str:
    return (
        "ServerRoot /var/www\n"
        "ServerName localhost\n"
        "Listen 8080\n"
        "PidFile /tmp/httpd.pid\n"
        "DefaultRuntimeDir /tmp\n"
        "ErrorLog /dev/stderr\n"
        "LogLevel warn\n"
        "LoadModule mpm_prefork_module modules/mod_mpm_prefork.so\n"
        "LoadModule authz_core_module modules/mod_authz_core.so\n"
        "LoadModule log_config_module modules/mod_log_config.so\n"
        "LoadModule headers_module modules/mod_headers.so\n"
        "LoadModule proxy_module modules/mod_proxy.so\n"
        "LoadModule proxy_http_module modules/mod_proxy_http.so\n"
        "LoadModule unixd_module modules/mod_unixd.so\n"
        "<VirtualHost *:8080>\n"
        "  ProxyRequests Off\n"
        "  ProxyPreserveHost On\n"
        f"  ProxyPass / http://{backend_host}:{backend_port}/\n"
        f"  ProxyPassReverse / http://{backend_host}:{backend_port}/\n"
        "  RequestHeader unset Remote-User\n"
        "  RequestHeader unset Remote-Groups\n"
        f'  RequestHeader set Remote-User "{TRUSTED_USER}"\n'
        "</VirtualHost>\n"
    )
