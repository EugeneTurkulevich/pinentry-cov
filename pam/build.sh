#!/bin/bash
# Збирає модуль і тести в pam/build. Нічого не встановлює.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
flags=(-std=c17 -O2 -Wall -Wextra -Werror -fstack-protector-strong)
# arm64e потрібен системному sudo, arm64 - локальним тестам
clang "${flags[@]}" -arch arm64 -arch arm64e -bundle -o build/pam_cov.so pam_cov.c -lpam
clang "${flags[@]}" -g -fsanitize=address,undefined -fno-sanitize-recover=all -o build/test_unit test_unit.c -lpam
clang "${flags[@]}" -o build/test_pam test_pam.c -lpam
./build/test_unit
./build/test_pam "$PWD/build/pam_cov.so" $'чужий\033[2Jтекст' 'два слова'
./build/test_pam "$PWD/build/pam_cov.so" "$(printf 'x%.0s' {1..5000})" > build/long.txt
tail -1 build/long.txt
