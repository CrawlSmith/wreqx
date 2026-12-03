#!/usr/bin/env python3
"""
同步 wreqx 上游仓库到纯上游分支 upstream 的辅助脚本。

设计目标：
1. 支持 `--check` 在任意分支下快速检查所有上游仓库是否有新提交（仅用 `git ls-remote`，不修改工作区）。
2. 在 `upstream` 分支上批量拉取最新上游快照（含 `btls` 的 `boringssl` 子模块），清理嵌套 `.git`/`.gitmodules`
   以及体积庞大但编译不需要的历史测试数据（`vendor/http2/fixtures`、`wreq-python/bench/data`）。
3. 显式 `git add -f` 跟踪 BoringSSL 必需的 `.json` 文件（避免 `vendor/btls/.gitignore` 的 `*.json` 规则吞掉
   `build.json` 与 `gen/sources.json`），保护本地 `target/` 编译缓存不被误删。
4. 同步完成后输出快照清单（默认写入 `target/upstream_sync_snapshot.json`），回到 `main` 合并完成后可通过
   `--apply-manifest` 一键更新 `vendor/sources.json` 的版本与上游 commit SHA，同时保留 `local_changes`。
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# 默认仓库清单：仅在本地与 main 分支都无法读取 vendor/sources.json 时兜底使用
DEFAULT_REPOS: dict[str, dict[str, Any]] = {
    "wreq": {
        "path": "wreq",
        "upstream": "https://github.com/0x676e67/wreq.git",
        "branch": "main",
    },
    "wreq-util": {
        "path": "wreq-util",
        "upstream": "https://github.com/0x676e67/wreq-util.git",
        "branch": "main",
    },
    "wreq-python": {
        "path": "wreq-python",
        "upstream": "https://github.com/0x676e67/wreq-python.git",
        "branch": "main",
    },
    "btls": {
        "path": "vendor/btls",
        "upstream": "https://github.com/0x676e67/btls.git",
        "branch": "main",
    },
    "boringssl": {
        "path": "vendor/btls/btls-sys/deps/boringssl",
        "upstream": "https://github.com/google/boringssl.git",
        "branch": "HEAD (submodule)",
    },
    "netty": {
        "path": "vendor/netty",
        "upstream": "https://github.com/0x676e67/netty.git",
        "branch": "main",
    },
    "http2": {
        "path": "vendor/http2",
        "upstream": "https://github.com/0x676e67/http2.git",
        "branch": "master",
    },
    "chromium-roots": {
        "path": "vendor/chromium-roots",
        "upstream": "https://github.com/0x676e67/chromium-roots.git",
        "branch": "main",
    },
    "http3": {
        "path": "vendor/http3",
        "upstream": "https://github.com/0x676e67/http3.git",
        "branch": "main",
    },
    "quic": {
        "path": "vendor/quic",
        "upstream": "https://github.com/0x676e67/quic.git",
        "branch": "main",
    },
}

# 同步时需要删除的上游大体积非编译目录（相对仓库根目录）
EXCLUDED_SUBPATHS: tuple[str, ...] = (
    "vendor/http2/fixtures",
    "wreq-python/bench/data",
)

# 受上游子目录 .gitignore 影响、必须强制跟踪的目录及文件后缀
FORCE_TRACK_JSON_ROOTS: tuple[str, ...] = (
    "vendor/btls/btls-sys/deps/boringssl",
)


@dataclass
class RepoSpec:
    """
    单个上游仓库的同步元信息。
    """

    name: str
    rel_path: str
    upstream_url: str
    branch: str
    current_commit: str = ""
    current_version: str = ""
    is_submodule: bool = False


def run_cmd(
    args: list[str],
    cwd: Path,
    *,
    capture: bool = True,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    """
    执行外部命令并在失败时抛出包含标准错误信息的异常。
    """
    result = subprocess.run(
        args,
        cwd=str(cwd),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=capture,
    )
    if check and result.returncode != 0:
        stderr = (result.stderr or "").strip()
        stdout = (result.stdout or "").strip()
        detail = stderr or stdout or f"exit code {result.returncode}"
        raise RuntimeError(f"命令执行失败: {' '.join(args)}\n{detail}")
    return result


def remove_readonly(func: Any, path: str, _exc_info: Any) -> None:
    """
    处理 Windows 下 `.git` 索引或对象文件的只读属性，确保临时目录可被干净删除。
    """
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def rmtree_safe(path: Path) -> None:
    """
    兼容 Windows 只读文件权限的安全递归删除函数。
    """
    if not path.exists():
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=remove_readonly)
    else:
        shutil.rmtree(path, onerror=remove_readonly)


def get_repo_root() -> Path:
    """
    定位当前脚本所属的 monorepo 根目录。
    """
    return Path(__file__).resolve().parent.parent


def get_current_branch(repo_root: Path) -> str:
    """
    获取当前 Git 分支名称。
    """
    proc = run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_root)
    return proc.stdout.strip()


def is_working_tree_clean(repo_root: Path) -> bool:
    """
    检查当前工作区（忽略未跟踪的 target/ 等被 .gitignore 排除目录）是否干净。
    """
    proc = run_cmd(["git", "status", "--porcelain"], cwd=repo_root)
    return proc.stdout.strip() == ""


def load_sources_manifest(repo_root: Path) -> dict[str, Any]:
    """
    加载 `vendor/sources.json`；当运行在纯 `upstream` 分支上时自动回退从 `main` 分支读取。
    """
    disk_path = repo_root / "vendor" / "sources.json"
    if disk_path.is_file():
        return json.loads(disk_path.read_text(encoding="utf-8"))

    # 纯 upstream 分支不包含 vendor/sources.json，从 main 分支读取最新清单
    proc = run_cmd(
        ["git", "show", "main:vendor/sources.json"],
        cwd=repo_root,
        check=False,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        return json.loads(proc.stdout)

    return {"repositories": DEFAULT_REPOS}


def parse_repo_specs(manifest: dict[str, Any]) -> list[RepoSpec]:
    """
    将清单字典解析为按顺序排列的 RepoSpec 列表，并标记 boringssl 子模块。
    """
    repos_raw = manifest.get("repositories", DEFAULT_REPOS)
    specs: list[RepoSpec] = []
    for name, cfg in repos_raw.items():
        branch = str(cfg.get("branch", "main"))
        is_sub = name == "boringssl" or "submodule" in branch.lower()
        specs.append(
            RepoSpec(
                name=name,
                rel_path=str(cfg["path"]),
                upstream_url=str(cfg["upstream"]),
                branch=branch,
                current_commit=str(cfg.get("upstream_commit", "")),
                current_version=str(cfg.get("version", "")),
                is_submodule=is_sub,
            )
        )
    return specs


def query_remote_head(repo_root: Path, url: str, branch: str) -> str:
    """
    使用 `git ls-remote` 查询指定上游分支的最新提交 SHA，不产生本地克隆开销。
    """
    ref = f"refs/heads/{branch}"
    proc = run_cmd(["git", "ls-remote", url, ref], cwd=repo_root)
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == ref:
            return parts[0]
    raise RuntimeError(f"无法在 {url} 找到分支 {ref}")


def detect_crate_version(repo_dir: Path) -> str:
    """
    从同步后的 Cargo.toml 或 pyproject.toml 中提取包版本号，便于回写清单。
    """
    cargo_toml = repo_dir / "Cargo.toml"
    if cargo_toml.is_file():
        text = cargo_toml.read_text(encoding="utf-8", errors="replace")
        # 优先匹配 [package] 或 [workspace.package] 下的第一个 version = "..."
        match = re.search(r'(?m)^\s*version\s*=\s*"([^"]+)"', text)
        if match:
            return match.group(1)

    pyproject = repo_dir / "pyproject.toml"
    if pyproject.is_file():
        text = pyproject.read_text(encoding="utf-8", errors="replace")
        match = re.search(r'(?m)^\s*version\s*=\s*"([^"]+)"', text)
        if match:
            return match.group(1)

    return ""


def strip_nested_git_metadata(target_dir: Path) -> int:
    """
    递归清除目标目录内的嵌套 `.git` 目录/文件与 `.gitmodules`，确保 monorepo 单一 Git 管理。
    """
    removed = 0
    for root, dirs, files in os.walk(target_dir, topdown=True):
        root_path = Path(root)
        if ".git" in dirs:
            rmtree_safe(root_path / ".git")
            dirs.remove(".git")
            removed += 1
        for meta_name in (".git", ".gitmodules"):
            if meta_name in files:
                meta_path = root_path / meta_name
                try:
                    os.chmod(meta_path, stat.S_IWRITE)
                    meta_path.unlink()
                    removed += 1
                except OSError:
                    pass
    return removed


def handle_check(repo_root: Path, specs: list[RepoSpec]) -> int:
    """
    执行 `--check`：对比本地记录的上游 SHA 与远端最新 HEAD，输出直观更新表。
    """
    print(f"{'仓库':<16} {'分支':<10} {'本地记录':<12} {'上游最新':<12} 状态")
    print("-" * 72)
    outdated = 0
    for spec in specs:
        if spec.is_submodule:
            local_short = spec.current_commit[:10] if spec.current_commit else "-"
            print(f"{spec.name:<16} {'submodule':<10} {local_short:<12} {'(随btls)':<12} 由 btls 锁定")
            continue
        remote_sha = query_remote_head(repo_root, spec.upstream_url, spec.branch)
        local_short = spec.current_commit[:10] if spec.current_commit else "-"
        remote_short = remote_sha[:10]
        if spec.current_commit == remote_sha:
            status = "最新"
        else:
            status = "有更新"
            outdated += 1
        print(f"{spec.name:<16} {spec.branch:<10} {local_short:<12} {remote_short:<12} {status}")

    print("-" * 72)
    print(f"检查完成：共 {outdated} 个上游仓库存在新提交。")
    return 0


def handle_apply_manifest(repo_root: Path, manifest_file: Path) -> int:
    """
    将同步快照中的最新 SHA、版本号和同步日期写回 `vendor/sources.json`，完整保留 `local_changes`。
    """
    sources_path = repo_root / "vendor" / "sources.json"
    if not sources_path.is_file():
        raise RuntimeError(f"未找到 {sources_path}，请在 main 分支执行 --apply-manifest")
    if not manifest_file.is_file():
        raise RuntimeError(f"未找到同步快照文件: {manifest_file}")

    sources = json.loads(sources_path.read_text(encoding="utf-8"))
    snapshot = json.loads(manifest_file.read_text(encoding="utf-8"))

    sources["pulled_at"] = snapshot.get("pulled_at", dt.date.today().isoformat())
    repos = sources.setdefault("repositories", {})
    updated_count = 0
    for name, info in snapshot.get("repositories", {}).items():
        if name not in repos:
            continue
        if info.get("upstream_commit"):
            repos[name]["upstream_commit"] = info["upstream_commit"]
        if info.get("version"):
            repos[name]["version"] = info["version"]
        updated_count += 1

    sources_path.write_text(
        json.dumps(sources, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"已更新 {sources_path}（同步了 {updated_count} 条仓库记录，保留原有 local_changes）。")
    return 0


def sync_repositories(
    repo_root: Path,
    specs: list[RepoSpec],
    *,
    selected_names: set[str] | None,
    dry_run: bool,
    switch_to_upstream: bool,
    allow_any_branch: bool,
    snapshot_out: Path,
) -> int:
    """
    执行上游仓库拉取、替换、清理、暂存与快照记录。
    """
    top_specs = [s for s in specs if not s.is_submodule]
    if selected_names:
        unknown = selected_names - {s.name for s in top_specs}
        if unknown:
            raise RuntimeError(f"未知仓库名: {', '.join(sorted(unknown))}")
        top_specs = [s for s in top_specs if s.name in selected_names]

    current_branch = get_current_branch(repo_root)
    if dry_run:
        print(f"[DRY-RUN] 当前分支: {current_branch}")
        print("[DRY-RUN] 计划同步以下上游仓库：")
        for spec in top_specs:
            extra = " (含 boringssl 子模块)" if spec.name == "btls" else ""
            print(f"  - {spec.name:<15} {spec.upstream_url}@{spec.branch} -> {spec.rel_path}{extra}")
        print(f"[DRY-RUN] 将清理排除目录: {', '.join(EXCLUDED_SUBPATHS)}")
        print(f"[DRY-RUN] 将强制跟踪 JSON 目录: {', '.join(FORCE_TRACK_JSON_ROOTS)}")
        print(f"[DRY-RUN] 快照清单输出路径: {snapshot_out}")
        return 0

    if not is_working_tree_clean(repo_root):
        raise RuntimeError("当前工作区存在未提交改动，请先 commit 或 stash 后再同步上游。")

    if current_branch != "upstream":
        if switch_to_upstream:
            print(f"当前位于分支 {current_branch}，自动切换到 upstream 分支...")
            run_cmd(["git", "checkout", "upstream"], cwd=repo_root)
        elif not allow_any_branch:
            raise RuntimeError(
                f"安全拦截：当前分支为 '{current_branch}' 而非 'upstream'。"
                "请先执行 `git checkout upstream`，或附加 `--switch-to-upstream` 参数。"
            )

    recorded: dict[str, dict[str, str]] = {}
    with tempfile.TemporaryDirectory(prefix="wreqx-upstream-") as tmp_dir_str:
        tmp_root = Path(tmp_dir_str)
        for spec in top_specs:
            clone_dir = tmp_root / spec.name
            cmd = [
                "git",
                "clone",
                "--depth",
                "1",
                "--branch",
                spec.branch,
            ]
            if spec.name == "btls":
                cmd.extend(["--recurse-submodules", "--shallow-submodules"])
            cmd.extend([spec.upstream_url, str(clone_dir)])

            print(f"正在克隆 {spec.name} ({spec.branch})...")
            run_cmd(cmd, cwd=repo_root)

            head_sha = run_cmd(["git", "rev-parse", "HEAD"], cwd=clone_dir).stdout.strip()
            version = detect_crate_version(clone_dir)
            recorded[spec.name] = {
                "upstream_commit": head_sha,
                "version": version,
            }

            if spec.name == "btls":
                boringssl_dir = clone_dir / "btls-sys" / "deps" / "boringssl"
                if boringssl_dir.is_dir():
                    bssl_sha = run_cmd(["git", "rev-parse", "HEAD"], cwd=boringssl_dir).stdout.strip()
                    recorded["boringssl"] = {
                        "upstream_commit": bssl_sha,
                        "version": "",
                    }

            strip_nested_git_metadata(clone_dir)

            target_dir = repo_root / spec.rel_path
            target_dir.parent.mkdir(parents=True, exist_ok=True)
            if target_dir.exists():
                rmtree_safe(target_dir)
            shutil.move(str(clone_dir), str(target_dir))
            print(f"  已更新 {spec.rel_path} -> {head_sha[:10]} (version={version or 'n/a'})")

    # 清理上游体积大但编译不需要的历史测试/压测数据
    for rel_excluded in EXCLUDED_SUBPATHS:
        excluded_path = repo_root / rel_excluded
        if excluded_path.exists():
            rmtree_safe(excluded_path)
            print(f"已清理排除目录: {rel_excluded}")

    # 暂存所有上游变更，并强制跟踪受 vendor/btls/.gitignore 影响的 BoringSSL .json 文件
    run_cmd(["git", "add", "-A"], cwd=repo_root)
    for rel_json_root in FORCE_TRACK_JSON_ROOTS:
        json_root = repo_root / rel_json_root
        if not json_root.is_dir():
            continue
        json_files = [
            str(p.relative_to(repo_root)).replace("\\", "/")
            for p in json_root.rglob("*.json")
            if p.is_file()
        ]
        if json_files:
            run_cmd(["git", "add", "-f", "--", *json_files], cwd=repo_root)
            print(f"已强制跟踪 {len(json_files)} 个 BoringSSL JSON 构建清单文件。")

    snapshot_out.parent.mkdir(parents=True, exist_ok=True)
    snapshot_payload = {
        "pulled_at": dt.date.today().isoformat(),
        "repositories": recorded,
    }
    snapshot_out.write_text(
        json.dumps(snapshot_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    diff_stat = run_cmd(["git", "diff", "--cached", "--stat"], cwd=repo_root).stdout.strip()
    print("\n=== 上游同步暂存摘要 ===")
    print(diff_stat or "(无文件变化，上游已是最新)")
    print(f"\n快照清单已写入: {snapshot_out}")
    print("\n下一步建议操作：")
    print(f'  1. git commit -m "chore: sync upstream wreq stack ({dt.date.today().isoformat()})"')
    print("  2. git push origin upstream")
    print("  3. git checkout main")
    print("  4. git merge upstream")
    print(f"  5. python scripts/sync_upstream.py --apply-manifest {snapshot_out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """
    构建命令行参数解析器。
    """
    parser = argparse.ArgumentParser(
        description="同步 wreqx 上游全栈仓库到 upstream 分支的工具脚本",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="仅检查上游仓库是否有新提交（使用 git ls-remote，不修改任何文件）",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="仅打印同步计划，不执行克隆或工作区修改",
    )
    parser.add_argument(
        "--only",
        type=str,
        default="",
        help="仅同步指定的逗号分隔仓库名，例如: --only wreq,wreq-util,wreq-python",
    )
    parser.add_argument(
        "--switch-to-upstream",
        action="store_true",
        help="允许从其他分支（如 main）启动并在工作区干净时自动切换到 upstream 分支",
    )
    parser.add_argument(
        "--allow-any-branch",
        action="store_true",
        help="跳过分支保护检查（仅用于特殊调试，不建议常规使用）",
    )
    parser.add_argument(
        "--snapshot-out",
        type=str,
        default="target/upstream_sync_snapshot.json",
        help="输出同步提交 SHA 快照 JSON 的路径（默认位于忽略目录 target/ 下）",
    )
    parser.add_argument(
        "--apply-manifest",
        type=str,
        default="",
        help="在 main 分支将指定快照 JSON 中的上游 commit/version 合并写入 vendor/sources.json",
    )
    return parser


def main() -> int:
    """
    脚本主入口。
    """
    parser = build_parser()
    args = parser.parse_args()
    repo_root = get_repo_root()

    try:
        if args.apply_manifest:
            manifest_path = Path(args.apply_manifest)
            if not manifest_path.is_absolute():
                manifest_path = repo_root / manifest_path
            return handle_apply_manifest(repo_root, manifest_path)

        manifest = load_sources_manifest(repo_root)
        specs = parse_repo_specs(manifest)

        if args.check:
            return handle_check(repo_root, specs)

        selected = (
            {item.strip() for item in args.only.split(",") if item.strip()}
            if args.only
            else None
        )
        snapshot_out = Path(args.snapshot_out)
        if not snapshot_out.is_absolute():
            snapshot_out = repo_root / snapshot_out

        return sync_repositories(
            repo_root,
            specs,
            selected_names=selected,
            dry_run=args.dry_run,
            switch_to_upstream=args.switch_to_upstream,
            allow_any_branch=args.allow_any_branch,
            snapshot_out=snapshot_out,
        )
    except Exception as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
