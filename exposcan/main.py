"""ExpoScan - punto de entrada CLI.

Orquesta el flujo completo:
  linea base -> enumeracion -> (reconstruccion .git) -> triage IA
  -> expansion adaptativa -> cabeceras/TLS -> informe.

Uso:
  python -m exposcan.main -u http://objetivo.local:8000
  python -m exposcan.main -u http://host -w ruta/wordlist.txt --ai offline -o salida/

ADVERTENCIA LEGAL: usar unicamente contra sistemas propios o con autorizacion
expresa por escrito. El escaneo no autorizado puede ser delito.
"""
from __future__ import annotations

import argparse
import os
import sys
import time

from .config import load_dotenv
from .core.http_client import HttpClient
from .core.enumerator import Enumerator, load_wordlist
from .core.validator import build_baseline
from .core.scope import classify_target
from .core.git_dumper import GitDumper, is_git_exposed
from .core.headers import check_headers
from .ai.provider import AuditedProvider, get_provider
from .ai import triage as triage_mod
from .ai import expansion as expansion_mod
from .ai import report_ai
from .report import builder

DEFAULT_WORDLIST = os.path.join(os.path.dirname(__file__), "wordlists",
                                "sensitive_paths.txt")
BANNER = r"""
  ___               ___
 | __|_ ___ __  ___/ __| __ __ _ _ _
 | _|\ \ / '_ \/ _ \__ \/ _/ _` | ' \
 |___/_\_\ .__/\___/___/\__\__,_|_||_|
         |_|   escaner de exposicion web
"""


def log(msg: str, quiet: bool = False):
    if not quiet:
        print(msg, flush=True)


def run(args) -> int:
    t0 = time.perf_counter()
    quiet = args.quiet
    if not quiet:
        print(BANNER)
    log(f"[*] Objetivo: {args.url}", quiet)
    local, why = classify_target(args.url)
    if not local and not args.autorizado:
        print(f"[x] Objetivo fuera del alcance por defecto: {why}.\n"
              "    Solo se escanean sin confirmacion objetivos locales o de laboratorio.\n"
              "    Si tienes AUTORIZACION ESCRITA del propietario, repite con --autorizado.",
              file=sys.stderr)
        return 3
    log(f"    alcance: {why}" + (" [autorizacion declarada]" if not local else ""), quiet)

    client = HttpClient(timeout=args.timeout, verify_tls=not args.insecure,
                        delay=args.delay)

    # 1. Linea base
    log("[*] Construyendo linea base (soft-404)...", quiet)
    baseline = build_baseline(client, args.url)
    if baseline:
        log(f"    linea base: estado={baseline.status} long={baseline.length}", quiet)
    else:
        log("    sin linea base utilizable (se continua con menor precision)", quiet)

    # 2. Enumeracion
    paths = load_wordlist(args.wordlist)
    log(f"[*] Enumerando {len(paths)} rutas con {args.threads} hilos...", quiet)

    def progress(done, total):
        if not quiet and done % 10 == 0:
            print(f"\r    progreso: {done}/{total}", end="", flush=True)

    enum = Enumerator(client=client, threads=args.threads, progress_cb=progress)
    scanned = set(paths)
    findings = enum.scan(args.url, paths, baseline)
    if not quiet:
        print()
    log(f"    hallazgos iniciales: {len(findings)}", quiet)

    # 3. Reconstruccion .git si procede
    git_result = None
    if not args.no_git and is_git_exposed(client, args.url):
        log("[!] .git expuesto: intentando reconstruccion...", quiet)
        out_git = os.path.join(args.output, "git_dump")
        git_result = GitDumper(client, args.url, out_git).dump()
        log(f"    {git_result.message}", quiet)

    # 4. Proveedor de IA
    provider = get_provider(args.ai)
    if args.ai in ("ollama", "api") and not provider.is_llm:
        motivo = getattr(provider, "reason", None) or "no disponible"
        log(f"[!] Se pidio --ai {args.ai} pero {motivo}. Se usa el motor offline.", quiet)
    if provider.is_llm:
        audit_path = os.path.join(args.output, "ai_audit.jsonl")
        if os.path.exists(audit_path):
            os.remove(audit_path)
        provider = AuditedProvider(provider, audit_path)
        extra = " (EXTERNO: se envian fragmentos redactados)" if provider.name == "api" else " (local)"
        log(f"[*] Motor IA: {provider.name} / {getattr(provider.inner, 'model', '')}{extra}", quiet)
        log(f"    auditoria de prompts: {audit_path}", quiet)
    else:
        log(f"[*] Motor IA: {provider.name} (reglas deterministas, sin envio de datos)", quiet)

    # 5. Triage
    log("[*] Triage de hallazgos...", quiet)
    triage_mod.triage(findings, provider)

    # 6. Expansion adaptativa (bucle acotado)
    if not args.no_expand:
        head_resp = client.get(args.url)
        # La portada es una fuente clave de fingerprinting: se incluye su cuerpo
        # junto con las cabeceras y los previews de los hallazgos.
        preview_blob = (head_resp.text + " "
                        + " ".join(f.content_preview for f in findings))
        techs = expansion_mod.detect_tech(head_resp.headers, preview_blob)
        if techs:
            log(f"[*] Tecnologias detectadas: {', '.join(techs)}", quiet)
            for it in range(args.max_iter):
                new_paths = expansion_mod.expand(techs, scanned, provider)
                if not new_paths:
                    break
                log(f"    iteracion {it+1}: {len(new_paths)} rutas nuevas", quiet)
                scanned.update(new_paths)
                extra = enum.scan(args.url, new_paths, baseline)
                if extra:
                    triage_mod.triage(extra, provider)
                    findings.extend(extra)
                else:
                    break

    # 7. Cabeceras y TLS
    headers_report = None
    if not args.no_headers:
        log("[*] Auditando cabeceras de seguridad y TLS...", quiet)
        headers_report = check_headers(client, args.url)

    # 8. Recomendaciones + informe
    log("[*] Generando recomendaciones e informe...", quiet)
    recommendations = report_ai.build_recommendations(findings, provider)
    meta = {"alcance": why, "autorizacion_declarada": bool(args.autorizado),
            "ai_mode": provider.name,
            "ai_model": getattr(getattr(provider, "inner", provider), "model", None),
            "ai_llamadas": getattr(provider, "calls", 0),
            "ai_fallos": getattr(provider, "failures", 0),
            "wordlist": args.wordlist,
            "duracion_s": round(time.perf_counter() - t0, 2)}
    payload = builder.build_payload(args.url, findings, headers_report,
                                    git_result, recommendations, meta)
    paths_out = builder.write_all(args.output, payload, findings)

    client.close()
    log("\n[+] Resumen por severidad: " + str(payload["resumen"]["por_severidad"]), quiet)
    log(f"[+] Informes generados en: {args.output}", quiet)
    for k, v in paths_out.items():
        log(f"    {k}: {v}", quiet)
    log(f"[+] Tiempo total: {meta['duracion_s']} s", quiet)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="exposcan",
        description="Escaner de artefactos y configuraciones sensibles expuestas.")
    p.add_argument("-u", "--url", required=True, help="URL objetivo (http/https)")
    p.add_argument("-w", "--wordlist", default=DEFAULT_WORDLIST,
                   help="Diccionario de rutas (por defecto el incluido)")
    p.add_argument("-o", "--output", default="resultado",
                   help="Directorio de salida de los informes")
    p.add_argument("-t", "--threads", type=int, default=20, help="Hilos concurrentes")
    p.add_argument("--timeout", type=float, default=8.0, help="Timeout por peticion (s)")
    p.add_argument("--delay", type=float, default=0.0, help="Pausa entre peticiones (s)")
    p.add_argument("--ai", default=None,
                   choices=["auto", "offline", "ollama", "api"],
                   help="Motor de IA a usar (por defecto EXPOSCAN_AI_MODE o 'auto')")
    p.add_argument("--env-file", default=".env",
                   help="Archivo .env con la configuracion de IA (por defecto ./.env)")
    p.add_argument("--max-iter", type=int, default=2,
                   help="Iteraciones maximas de expansion adaptativa")
    p.add_argument("--autorizado", action="store_true",
                   help="Declaro tener autorizacion escrita para un objetivo publico")
    p.add_argument("--insecure", action="store_true", help="No verificar certificado TLS")
    p.add_argument("--no-git", action="store_true", help="Desactivar modulo .git")
    p.add_argument("--no-headers", action="store_true", help="Desactivar modulo cabeceras/TLS")
    p.add_argument("--no-expand", action="store_true", help="Desactivar expansion adaptativa")
    p.add_argument("-q", "--quiet", action="store_true", help="Modo silencioso")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    load_dotenv(args.env_file)
    if args.ai is None:
        args.ai = os.environ.get("EXPOSCAN_AI_MODE", "auto")
        if args.ai not in ("auto", "offline", "ollama", "api"):
            print(f"[x] EXPOSCAN_AI_MODE no valido: {args.ai}", file=sys.stderr)
            return 2
    if not args.url.startswith(("http://", "https://")):
        print("[x] La URL debe empezar por http:// o https://", file=sys.stderr)
        return 2
    try:
        return run(args)
    except KeyboardInterrupt:
        print("\n[x] Interrumpido por el usuario.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
