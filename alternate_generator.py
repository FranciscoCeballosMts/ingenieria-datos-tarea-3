#!/usr/bin/env python3
"""
clone_lf_repos.py
-----------------
Clona todos los repositorios públicos (y/o privados) de una organización
de GitHub y deja la estructura lista para generar SBOMs con Syft o similar.

Uso:
    python clone_lf_repos.py --org linuxfoundation --token ghp_xxx
    python clone_lf_repos.py --org LF-Engineering --token ghp_xxx --output ./repos --workers 8

Requisitos:
    pip install requests gitpython tqdm
"""

import argparse
import logging
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import requests
from tqdm import tqdm

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("clone_lf_repos.log", encoding="utf-8"),
    ],
)
log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# GitHub API helpers
# ---------------------------------------------------------------------------
GITHUB_API = "https://api.github.com"


def get_headers(token: str) -> dict:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def list_org_repos(org: str, token: str, repo_type: str = "public") -> list[dict]:
    """
    Devuelve la lista completa de repositorios de la organización.
    repo_type: 'all' | 'public' | 'private' | 'forks' | 'sources' | 'member'
    """
    repos = []
    page = 1
    per_page = 100

    log.info(f"Consultando repositorios de la organización '{org}' (tipo: {repo_type})...")

    while True:
        url = f"{GITHUB_API}/orgs/{org}/repos"
        params = {"type": repo_type, "per_page": per_page, "page": page}
        response = requests.get(url, headers=get_headers(token), params=params, timeout=30)

        if response.status_code == 401:
            log.error("Token inválido o sin permisos. Verifica tu GITHUB_TOKEN.")
            sys.exit(1)
        if response.status_code == 404:
            log.error(f"Organización '{org}' no encontrada.")
            sys.exit(1)
        if response.status_code == 403:
            reset = response.headers.get("X-RateLimit-Reset", "?")
            log.error(f"Rate limit alcanzado. Se resetea en epoch {reset}.")
            sys.exit(1)

        response.raise_for_status()
        batch = response.json()

        if not batch:
            break

        repos.extend(batch)
        log.info(f"  Página {page}: {len(batch)} repos obtenidos (total acumulado: {len(repos)})")
        page += 1

        # Respetar rate limit
        remaining = int(response.headers.get("X-RateLimit-Remaining", 1))
        if remaining < 10:
            wait = max(0, int(response.headers.get("X-RateLimit-Reset", time.time())) - int(time.time())) + 2
            log.warning(f"Rate limit bajo ({remaining} restantes). Esperando {wait}s...")
            time.sleep(wait)

    log.info(f"Total de repositorios encontrados: {len(repos)}")
    return repos


# ---------------------------------------------------------------------------
# Clonado / actualización
# ---------------------------------------------------------------------------
def clone_or_pull(repo: dict, output_dir: Path, use_ssh: bool) -> tuple[str, str, str]:
    """
    Clona el repo si no existe, o hace `git pull` si ya existe.
    Retorna (nombre, estado, mensaje).
    """
    try:
        import git  # importación local para detectar error temprano
    except ImportError:
        log.error("Falta el paquete 'gitpython'. Instálalo con: pip install gitpython")
        sys.exit(1)

    name = repo["name"]
    clone_url = repo["ssh_url"] if use_ssh else repo["clone_url"]
    dest = output_dir / name

    try:
        if dest.exists():
            repo_obj = git.Repo(dest)
            origin = repo_obj.remotes.origin
            origin.pull()
            return name, "updated", ""
        else:
            git.Repo.clone_from(clone_url, dest, depth=None)
            return name, "cloned", ""
    except git.exc.GitCommandError as e:
        return name, "error", str(e)
    except Exception as e:
        return name, "error", str(e)


def run_clone_jobs(repos: list[dict], output_dir: Path, workers: int, use_ssh: bool):
    output_dir.mkdir(parents=True, exist_ok=True)

    results = {"cloned": 0, "updated": 0, "error": 0}
    errors = []

    log.info(f"Iniciando clonado con {workers} workers paralelos en '{output_dir}'...")

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(clone_or_pull, repo, output_dir, use_ssh): repo["name"]
            for repo in repos
            if not repo.get("archived", False) or args.include_archived
        }

        with tqdm(total=len(futures), unit="repo", desc="Clonando") as pbar:
            for future in as_completed(futures):
                name, status, msg = future.result()
                results[status] += 1
                if status == "error":
                    errors.append((name, msg))
                    log.warning(f"  ✗ {name}: {msg}")
                else:
                    log.debug(f"  ✓ {name}: {status}")
                pbar.update(1)
                pbar.set_postfix(results)

    log.info("\n=== Resumen ===")
    log.info(f"  Clonados:     {results['cloned']}")
    log.info(f"  Actualizados: {results['updated']}")
    log.info(f"  Errores:      {results['error']}")

    if errors:
        log.warning("\nRepositorios con errores:")
        for name, msg in errors:
            log.warning(f"  - {name}: {msg}")

    return results, errors


# ---------------------------------------------------------------------------
# Exportar lista de repos para SBOM
# ---------------------------------------------------------------------------
def export_repo_list(repos: list[dict], output_dir: Path):
    """Genera un archivo con la lista de rutas clonadas para procesar con Syft/cdxgen."""
    list_file = output_dir / "repos_for_sbom.txt"
    with open(list_file, "w") as f:
        for repo in repos:
            f.write(str(output_dir / repo["name"]) + "\n")
    log.info(f"Lista de repos exportada a: {list_file}")

    script_file = output_dir / "generate_sboms.sh"
    with open(script_file, "w") as f:
        f.write("#!/usr/bin/env bash\n")
        f.write("# Script generado automáticamente para producir SBOMs con Syft\n")
        f.write("# Requisito: syft instalado (https://github.com/anchore/syft)\n\n")
        f.write('set -euo pipefail\n\n')
        f.write(f'REPOS_DIR="{output_dir.resolve()}"\n')
        f.write('SBOM_DIR="${REPOS_DIR}/sboms"\n')
        f.write('mkdir -p "${SBOM_DIR}"\n\n')
        f.write('for repo_path in "${REPOS_DIR}"/*/; do\n')
        f.write('    repo_name=$(basename "${repo_path}")\n')
        f.write('    echo "Generando SBOM para: ${repo_name}"\n')
        f.write('    syft dir:"${repo_path}" \\\n')
        f.write('        -o cyclonedx-json="${SBOM_DIR}/${repo_name}.cyclonedx.json" \\\n')
        f.write('        -o spdx-json="${SBOM_DIR}/${repo_name}.spdx.json" \\\n')
        f.write('        --quiet\n')
        f.write('done\n\n')
        f.write('echo "SBOMs generados en: ${SBOM_DIR}"\n')

    os.chmod(script_file, 0o755)
    log.info(f"Script de generación de SBOMs creado: {script_file}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def parse_args():
    parser = argparse.ArgumentParser(
        description="Clona todos los repos de una organización GitHub para generar SBOMs."
    )
    parser.add_argument(
        "--org",
        default="linuxfoundation",
        help="Nombre de la organización GitHub (default: linuxfoundation)",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("GITHUB_TOKEN", ""),
        help="Personal Access Token de GitHub. También acepta la variable de entorno GITHUB_TOKEN.",
    )
    parser.add_argument(
        "--output",
        default="./lf_repos",
        help="Directorio de destino para los repositorios (default: ./lf_repos)",
    )
    parser.add_argument(
        "--type",
        dest="repo_type",
        default="public",
        choices=["all", "public", "private", "forks", "sources", "member"],
        help="Tipo de repositorios a clonar (default: public)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=4,
        help="Número de clonados en paralelo (default: 4)",
    )
    parser.add_argument(
        "--ssh",
        action="store_true",
        help="Usar SSH en lugar de HTTPS para clonar",
    )
    parser.add_argument(
        "--include-archived",
        action="store_true",
        help="Incluir repositorios archivados",
    )
    parser.add_argument(
        "--filter",
        dest="name_filter",
        default="",
        help="Clonar solo repos cuyo nombre contenga este texto (case-insensitive)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Solo listar repos sin clonar",
    )
    return parser.parse_args()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    args = parse_args()

    if not args.token:
        log.warning(
            "No se proporcionó GITHUB_TOKEN. La API de GitHub tiene límite de 60 req/hora sin autenticación."
        )

    repos = list_org_repos(args.org, args.token, args.repo_type)

    # Filtro opcional por nombre
    if args.name_filter:
        repos = [r for r in repos if args.name_filter.lower() in r["name"].lower()]
        log.info(f"Repos tras aplicar filtro '{args.name_filter}': {len(repos)}")

    if args.dry_run:
        log.info("=== DRY RUN: repositorios que se clonarían ===")
        for r in repos:
            archived = " [ARCHIVADO]" if r.get("archived") else ""
            print(f"  {r['full_name']}{archived}  ({r['clone_url']})")
        sys.exit(0)

    output_dir = Path(args.output)
    run_clone_jobs(repos, output_dir, args.workers, args.ssh)
    export_repo_list(repos, output_dir)

    log.info("\n✅ Proceso completado.")
    log.info(f"   Ejecuta '{output_dir}/generate_sboms.sh' para generar los SBOMs con Syft.")