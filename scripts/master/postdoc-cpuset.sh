#!/bin/sh
# Hopper supervises this command. Exec keeps the worker in the process group
# Hopper uses to stop it, and the CPU set also applies to Postdoc's children.
set -eu

if [ -z "${HOPPER_POSTDOC_CPUS:-}" ]; then
	exec /usr/local/bin/postdoc "$@"
fi

# Postdoc sizes its analysis pool from the host's core count, not from the CPU
# set it runs in. Confined to 102 of smaug's 128 CPUs it still ran 128 analysis
# threads, so narrowing the set only deepened the run queue on the CPUs it kept.
# Size the pool to the set, unless the operator has chosen a width.
if [ -z "${CLEAVE_RAYON_THREADS:-}" ]; then
	cpus=0
	old_ifs=$IFS
	IFS=,
	for range in $HOPPER_POSTDOC_CPUS; do
		cpus=$((cpus + ${range#*-} - ${range%-*} + 1))
	done
	IFS=$old_ifs
	export CLEAVE_RAYON_THREADS="$cpus"
fi
exec /bin/cpuset -l "$HOPPER_POSTDOC_CPUS" /usr/local/bin/postdoc "$@"
