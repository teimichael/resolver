#!/usr/bin/env bash

set -euo pipefail

TOOLS=(resolver)
# TOOLS=(slither ccc ethainter securify2 solhint teether resolver)
TIMEOUT=30
DATASET_DIR="dataset"
POSTPROCESS_ONLY=0
RAW_RESULTS_DIR="./analyzer/data/raw"
PARSED_RESULTS_DIR="./analyzer/data/parsed"

usage() {
  cat <<'EOF'
Usage:
  ./run_dataset_tools.sh
  ./run_dataset_tools.sh <category1> [category2 ...]
  ./run_dataset_tools.sh -c <category1,category2,...>
  ./run_dataset_tools.sh --postprocess-only
  ./run_dataset_tools.sh --postprocess-only <category1> [category2 ...]

Examples:
  ./run_dataset_tools.sh
  ./run_dataset_tools.sh access_control reentrancy
  ./run_dataset_tools.sh --categories access_control,reentrancy
  ./run_dataset_tools.sh --postprocess-only
  ./run_dataset_tools.sh --postprocess-only --categories access_control,reentrancy
EOF
}

shopt -s nullglob
selected_categories=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    -p|--postprocess-only)
      POSTPROCESS_ONLY=1
      shift
      ;;
    -c|--categories)
      if [[ $# -lt 2 ]]; then
        echo "Error: '$1' requires a comma-separated argument." >&2
        exit 1
      fi
      IFS=',' read -r -a parsed_categories <<< "$2"
      selected_categories+=("${parsed_categories[@]}")
      shift 2
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do
        selected_categories+=("$1")
        shift
      done
      ;;
    -*)
      echo "Error: unknown option '$1'." >&2
      usage
      exit 1
      ;;
    *)
      selected_categories+=("$1")
      shift
      ;;
  esac
done

if [[ "$POSTPROCESS_ONLY" -eq 1 ]]; then
  result_dirs=()

  if [[ ! -d "$RAW_RESULTS_DIR" ]]; then
    echo "Error: expected existing raw results directory '$RAW_RESULTS_DIR'." >&2
    exit 1
  fi

  mkdir -p "$PARSED_RESULTS_DIR"

  if [[ ${#selected_categories[@]} -eq 0 ]]; then
    result_dirs=("$RAW_RESULTS_DIR"/results_*/)
  else
    for category in "${selected_categories[@]}"; do
      result_dir="$RAW_RESULTS_DIR/results_${category}/"
      if [[ ! -d "$result_dir" ]]; then
        echo "Error: expected existing results directory '$result_dir'." >&2
        exit 1
      fi
      result_dirs+=("$result_dir")
    done
  fi

  if [[ ${#result_dirs[@]} -eq 0 ]]; then
    echo "No produced results directories found (expected pattern: $RAW_RESULTS_DIR/results_*/)."
    exit 0
  fi

  for result_dir in "${result_dirs[@]}"; do
    result_dir="${result_dir%/}"
    result_name="$(basename "$result_dir")"
    csv_file="$PARSED_RESULTS_DIR/${result_name}.csv"

    echo "=== Post-processing: $result_dir ==="
    ./reparse "$result_dir"
    ./results2csv -p "$result_dir" > "$csv_file"
    echo "Done: $csv_file"
  done

  echo "All produced results post-processed."
  exit 0
fi

if [[ ! -d "$DATASET_DIR" ]]; then
  echo "Error: dataset directory '$DATASET_DIR' not found." >&2
  exit 1
fi

mkdir -p "$RAW_RESULTS_DIR" "$PARSED_RESULTS_DIR"

categories=()

if [[ ${#selected_categories[@]} -eq 0 ]]; then
  categories=("$DATASET_DIR"/*/)
else
  for category in "${selected_categories[@]}"; do
    category_dir="$DATASET_DIR/$category/"
    if [[ ! -d "$category_dir" ]]; then
      echo "Error: unknown dataset category '$category'." >&2
      exit 1
    fi
    categories+=("$category_dir")
  done
fi

if [[ ${#categories[@]} -eq 0 ]]; then
  echo "No dataset categories found in '$DATASET_DIR'."
  exit 0
fi

for category_dir in "${categories[@]}"; do
  category="$(basename "$category_dir")"
  result_dir="$RAW_RESULTS_DIR/results_${category}"
  csv_file="$PARSED_RESULTS_DIR/results_${category}.csv"
  files=("$category_dir"*)

  if [[ ${#files[@]} -eq 0 ]]; then
    echo "Skipping '$category': no files found."
    continue
  fi

  echo "=== Processing category: $category ==="

  # Remove stale output to make repeated runs deterministic.
  rm -rf "$result_dir"

  ./smartbugs -t "${TOOLS[@]}" -f "${files[@]}" --timeout "$TIMEOUT"

  if [[ ! -d results ]]; then
    echo "Error: expected 'results' directory was not created for '$category'." >&2
    exit 1
  fi

  mv results "$result_dir"
  ./reparse "$result_dir"
  ./results2csv -p "$result_dir" > "$csv_file"

  echo "Done: $result_dir and $csv_file"
done

echo "All dataset categories processed."