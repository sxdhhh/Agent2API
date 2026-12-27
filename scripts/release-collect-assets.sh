#!/usr/bin/env bash
# 收集并校验一次 Release 构建的公开附件（14 份）。
#
# 用法：bash scripts/release-collect-assets.sh <解包目录>
#
# 产出：
#   <解包目录>/release-assets/   可直接 gh release create 的附件目录
#   <解包目录>/version.txt       从产物名里取出的版本号（不带 v）
#   GITHUB_OUTPUT: version=<版本>
#
# 任一条不满足就非 0 退出 —— 少发一份附件的症状是「Release 建出来了，某类用户
# 却拿不到包」，属于最难查的静默故障，所以这里宁可不发。
#
# ── 为什么不用 `sha256sum -c` ────────────────────────────────
# Windows job 的 .sha256 是 PowerShell 生成的，行尾 CRLF；`-c` 会把 `\r` 当文件名
# 的一部分报错。这里只取首字段比对。
set -euo pipefail
shopt -s nullglob

dist="${1:?用法: release-collect-assets.sh <解包目录>}"
cd "$dist"

# ── 桌面端 4 份 + 服务端 6 份 ────────────────────────────────
# linux-desktop 的上传路径是 target/release/bundle/{deb,appimage}/*，包根取两者的
# 最近公共祖先，解出来是 linux-desktop/{deb,appimage}/… —— 不能按平层扫。
assets=()
for f in windows-nsis/*.exe \
         macos-universal/*.dmg \
         linux-desktop/*/*.deb \
         linux-desktop/*/*.AppImage \
         linux-server-amd64/* \
         linux-server-arm64/* \
         windows-server-amd64/*; do
  [ -f "$f" ] && assets+=("$f")
done

if [ "${#assets[@]}" -ne 10 ]; then
  echo "::error::桌面端与服务端附件不是十份（实际 ${#assets[@]} 份），拒绝发布："
  printf '  %s\n' "${assets[@]}"
  exit 1
fi

# ── 版本号：四份桌面端包名里嵌的是同一个，互相矛盾说明工件混了 ──
version=""
for name in windows-nsis/*.exe macos-universal/*.dmg linux-desktop/*/*.deb linux-desktop/*/*.AppImage; do
  base="${name##*/}"
  if [[ "$base" != Agent2API_* ]]; then
    echo "::error::产物名不符合 Agent2API_<版本>_… 的约定：$base"
    exit 1
  fi
  rest="${base#Agent2API_}"
  v="${rest%%_*}"
  if [ -z "$v" ] || [ "$v" = "$rest" ]; then
    echo "::error::从产物名里取不到版本号：$base"
    exit 1
  fi
  if [ -z "$version" ]; then
    version="$v"
  elif [ "$version" != "$v" ]; then
    echo "::error::产物名里的版本号不一致：$version 与 $v（$base）"
    exit 1
  fi
done

# ── 手机端 4 份（APK + IPA 及各自 sha256）─────────────────────
for mobile in "android-apk/Agent2API-${version}.apk" \
              "android-apk/Agent2API-${version}.apk.sha256" \
              "ios-ipa/Agent2API-${version}.ipa" \
              "ios-ipa/Agent2API-${version}.ipa.sha256"; do
  [ -f "$mobile" ] || { echo "::error::缺少手机端发布附件：$mobile"; exit 1; }
  assets+=("$mobile")
done
for extra in android-apk/* ios-ipa/*; do
  case "$extra" in
    "android-apk/Agent2API-${version}.apk"|"android-apk/Agent2API-${version}.apk.sha256"|\
    "ios-ipa/Agent2API-${version}.ipa"|"ios-ipa/Agent2API-${version}.ipa.sha256") ;;
    *) echo "::error::手机端产物目录存在预期之外的文件：$extra"; exit 1 ;;
  esac
done

# ── sha256 必须与包本身对得上 ────────────────────────────────
for sum in linux-server-amd64/*.sha256 linux-server-arm64/*.sha256 \
           windows-server-amd64/*.sha256 android-apk/*.sha256 ios-ipa/*.sha256; do
  [ -f "$sum" ] || continue
  pkg="${sum%.sha256}"
  [ -f "$pkg" ] || { echo "::error::$sum 存在但对应的包不在"; exit 1; }
  want="$(tr -d '\r' < "$sum" | awk 'NR == 1 { print $1 }')"
  got="$(sha256sum "$pkg" | awk '{ print $1 }')"
  if [ "$want" != "$got" ]; then
    echo "::error::${pkg##*/} 的 sha256 对不上（校验文件 $want，实际 $got）"
    exit 1
  fi
  echo "  OK ${pkg##*/}"
done

# ── 归拢成可上传的平层目录（gh release create 不认嵌套路径）──
rm -rf release-assets
mkdir -p release-assets
for f in "${assets[@]}"; do
  cp "$f" "release-assets/${f##*/}"
done

printf '%s\n' "$version" > version.txt
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "version=$version" >> "$GITHUB_OUTPUT"
fi
echo "→ 附件 $(ls -1 release-assets | wc -l) 份，版本 $version"
ls -1 release-assets