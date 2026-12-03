#!/bin/sh

if [ $# -lt 1 ]; then
	cat <<EOF
Usage: $0 PREFIX
EOF
	exit 1
fi

PREFIX="$1"
shift 1

failed=0

. $(dirname $0)/subunit.sh
. $(dirname $0)/common_test_fns.inc

RELEASE="release-4-8-0-pre1"
release_dir="$SRCDIR_ABS/source4/selftest/provisions/$RELEASE"

OLD_RELEASE="release-4-1-0rc3"
old_release_dir="$SRCDIR_ABS/source4/selftest/provisions/$OLD_RELEASE"

samba_tdbrestore=$(system_or_builddir_binary tdbrestore "${BINDIR}")

samba_undump="$SRCDIR_ABS/source4/selftest/provisions/undump.sh"

if [ ! -x $samba_undump ] || [ ! -d $release_dir ] || [ ! -d $old_release_dir ]; then
	subunit_start_test $RELEASE
	subunit_skip_test $RELEASE <<EOF
no test provision
EOF

	subunit_start_test "functional_prep"
	subunit_skip_test "functional_prep" <<EOF
no test provision
EOF

	subunit_start_test "functional_prep_old"
	subunit_skip_test "functional_prep_old" <<EOF
no test provision
EOF

	exit 0
fi

cleanup_output_directories()
{
	remove_directory $PREFIX/2012R2_schema
	remove_directory $PREFIX/2019_schema
	remove_directory $PREFIX/$RELEASE
	remove_directory $PREFIX/$OLD_RELEASE
}

undump()
{
	$samba_undump $release_dir $PREFIX/$RELEASE $samba_tdbrestore
}

undump_old()
{
	$samba_undump $old_release_dir $PREFIX/$OLD_RELEASE $samba_tdbrestore
}

PROVISION_OPTS="--use-ntvfs --host-ip6=::1 --host-ip=127.0.0.1"

provision_schema_2019_prep_skip()
{
	$PYTHON $BINDIR/samba-tool domain provision $PROVISION_OPTS --domain=REALM --realm=REALM.COM --targetdir=$PREFIX/2019_schema --base-schema=2019 --adprep-level=SKIP --host-name=FLPREP
}

provision_2012r2()
{
	$PYTHON $BINDIR/samba-tool domain provision $PROVISION_OPTS --domain=REALM --realm=REALM.COM --targetdir=$PREFIX/2012R2_schema --base-schema=2012_R2 --host-name=FLPREP
}

ldapcmp_ignore()
{
	# At some point we will need to ignore, but right now, it should be perfect
	IGNORE_ATTRS=$1
	$PYTHON $BINDIR/samba-tool ldapcmp tdb://$PREFIX/$2/private/sam.ldb tdb://$PREFIX/$3/private/sam.ldb --two --skip-missing-dn --filter msDS-SupportedEncryptionTypes,servicePrincipalName
}

ldapcmp()
{
	# Our functional prep doesn't set these values as they were not provided
	# These are XML schema based enumerations which are used for claims
	ldapcmp_ignore "msDS-ClaimPossibleValues" "$RELEASE" "2012R2_schema"
}

functional_prep_2016()
{
	$PYTHON $BINDIR/samba-tool domain functionalprep -H tdb://$PREFIX/2019_schema/private/sam.ldb --function-level=2016
}

level_raise_2012R2()
{
	$PYTHON $BINDIR/samba-tool domain level raise \
		-H tdb://$PREFIX/2019_schema/private/sam.ldb \
		--option="ad dc functional level = 2012_R2" \
		--domain-level=2012_R2 --forest-level=2012_R2
}

level_raise_2016()
{
	$PYTHON $BINDIR/samba-tool domain level raise \
		-H tdb://$PREFIX/2019_schema/private/sam.ldb \
		--option="ad dc functional level = 2016" \
		--domain-level=2016 --forest-level=2016
}

# Run a command that must fail with the given message
expect_error()
{
	msg="$1"
	shift 1

	out=$("$@" 2>&1)
	ret=$?
	echo "$out"

	if [ $ret -eq 0 ]; then
		echo "Fail: the command succeeded"
		return 1
	fi
	if ! echo "$out" | grep -q "$msg"; then
		echo "Fail: the output does not contain '$msg'"
		return 1
	fi
	return 0
}

level_raise_2025_schema_2019()
{
	expect_error "requires schema objectVersion 91" \
		$PYTHON $BINDIR/samba-tool domain level raise \
		-H tdb://$PREFIX/2019_schema/private/sam.ldb \
		--option="ad dc functional level = 2025" \
		--domain-level=2025 --forest-level=2025
}

functional_prep_2025_schema_2019()
{
	expect_error "requires schema objectVersion 91" \
		$PYTHON $BINDIR/samba-tool domain functionalprep \
		-H tdb://$PREFIX/2019_schema/private/sam.ldb \
		--function-level=2025
}

level_raise_2025_dc_2016()
{
	expect_error "lowest function level of a DC" \
		$PYTHON $BINDIR/samba-tool domain level raise \
		-H tdb://$PREFIX/2019_schema/private/sam.ldb \
		--option="ad dc functional level = 2016" \
		--domain-level=2025 --forest-level=2025
}

schema_upgrade_2025()
{
	$PYTHON $BINDIR/samba-tool domain schemaupgrade -H tdb://$PREFIX/2019_schema/private/sam.ldb --schema=2025
}

functional_prep_2025()
{
	$PYTHON $BINDIR/samba-tool domain functionalprep -H tdb://$PREFIX/2019_schema/private/sam.ldb --function-level=2025
}

level_raise_2025()
{
	$PYTHON $BINDIR/samba-tool domain level raise \
		-H tdb://$PREFIX/2019_schema/private/sam.ldb \
		--option="ad dc functional level = 2025" \
		--domain-level=2025 --forest-level=2025
}

level_show_2025()
{
	out=$($PYTHON $BINDIR/samba-tool domain level show \
		-H tdb://$PREFIX/2019_schema/private/sam.ldb \
		--option="ad dc functional level = 2025")
	echo "$out"

	found=$(echo "$out" | grep -c "(Windows) 2025$")
	if [ "$found" -eq 3 ]; then
		return 0
	fi

	echo "Fail: expected forest, domain and DC level 2025"
	return 1
}

# The 2025 schema adds the database 32K pages feature object, and at
# level 2025 the DC advertises 32K pages
check_32k_pages_2025()
{
	ldbsearch="ldbsearch"
	if [ -x "$BINDIR/ldbsearch" ]; then
		ldbsearch="$BINDIR/ldbsearch"
	fi

	sam="$PREFIX/2019_schema/private/sam.ldb"
	config=$($ldbsearch -H "$sam" --scope=base -b "" \
		configurationNamingContext |
		sed -n 's/^configurationNamingContext: //p')

	out=$($ldbsearch -H "$sam" -b "$config" \
		"(msDS-OptionalFeatureGUID=52982ac6-1e73-754f-ae24-73ae2775aab8)" \
		msDS-RequiredForestBehaviorVersion)
	echo "$out"
	if ! echo "$out" | grep -q "^msDS-RequiredForestBehaviorVersion: 10\$"; then
		echo "Fail: no database 32K pages feature object"
		return 1
	fi

	out=$($ldbsearch -H "$sam" -b "$config" "(objectClass=nTDSDSA)" \
		msDS-JetDBPageSize)
	echo "$out"
	if ! echo "$out" | grep -q "^msDS-JetDBPageSize: 32768\$"; then
		echo "Fail: the DC does not advertise 32K pages"
		return 1
	fi

	return 0
}

functional_prep_2012R2()
{
	$PYTHON $BINDIR/samba-tool domain functionalprep -H tdb://$PREFIX/2012R2_schema/private/sam.ldb --function-level=2012_R2
}

functional_prep_2012R2_old()
{
	$PYTHON $BINDIR/samba-tool domain functionalprep -H tdb://$PREFIX/$OLD_RELEASE/private/sam.ldb --function-level=2012_R2
}

functional_prep_2016_old()
{
	$PYTHON $BINDIR/samba-tool domain functionalprep -H tdb://$PREFIX/$OLD_RELEASE/private/sam.ldb --function-level=2016
}

steal_roles()
{
	# Must steal schema master and infrastructure roles first
	$PYTHON $BINDIR/samba-tool fsmo seize --role=schema -H tdb://$PREFIX/$OLD_RELEASE/private/sam.ldb --force
	$PYTHON $BINDIR/samba-tool fsmo seize --role=infrastructure -H tdb://$PREFIX/$OLD_RELEASE/private/sam.ldb --force
}

schema_upgrade_2012R2_old()
{
	$PYTHON $BINDIR/samba-tool domain schemaupgrade -H tdb://$PREFIX/$OLD_RELEASE/private/sam.ldb --schema=2012_R2
}

schema_upgrade_2019_old()
{
	$PYTHON $BINDIR/samba-tool domain schemaupgrade -H tdb://$PREFIX/$OLD_RELEASE/private/sam.ldb --schema=2019
}

# double-check we cleaned up from the last test run
cleanup_output_directories

testit $RELEASE undump || failed=$(expr $failed + 1)

# Provision a DC based on 2012R2 schema
testit "provision_2012R2_schema" provision_2012r2 || failed=$(expr $failed + 1)

# Perform functional prep up to 2012 R2 level
testit "functional_prep_2012R2" functional_prep_2012R2 || failed=$(expr $failed + 1)

# check that the databases are now the same
testit "check_databases_same" ldapcmp || failed=$(expr $failed + 1)

testit $OLD_RELEASE undump_old || failed=$(expr $failed + 1)

testit "steal_roles" steal_roles || failed=$(expr $failed + 1)

testit "schema_upgrade_2012R2_old" schema_upgrade_2012R2_old || failed=$(expr $failed + 1)
testit "functional_prep_2012R2_old" functional_prep_2012R2_old || failed=$(expr $failed + 1)

testit "schema_upgrade_2019_old" schema_upgrade_2019_old || failed=$(expr $failed + 1)
testit "functional_prep_2016_old" functional_prep_2016_old || failed=$(expr $failed + 1)

cleanup_output_directories

# Provision a DC based on 2019 schema
testit "provision_schema_2019_prep_skip" provision_schema_2019_prep_skip || failed=$(expr $failed + 1)

# Perform functional prep up to 2016 level
testit "functional_prep_2016" functional_prep_2016 || failed=$(expr $failed + 1)

# raise the levels to 2012_R2
testit "level_raise_2012R2" level_raise_2012R2 || failed=$(expr $failed + 1)
# raise the levels to 2016
testit "level_raise_2016" level_raise_2016 || failed=$(expr $failed + 1)

# level 2025 needs the 2025 schema
testit "level_raise_2025_schema_2019" level_raise_2025_schema_2019 || failed=$(expr $failed + 1)
testit "functional_prep_2025_schema_2019" functional_prep_2025_schema_2019 || failed=$(expr $failed + 1)

testit "schema_upgrade_2025" schema_upgrade_2025 || failed=$(expr $failed + 1)

# the DC must claim 2025 before the levels can be raised to 2025
testit "level_raise_2025_dc_2016" level_raise_2025_dc_2016 || failed=$(expr $failed + 1)

# prepare for and raise the levels to 2025
testit "functional_prep_2025" functional_prep_2025 || failed=$(expr $failed + 1)
testit "level_raise_2025" level_raise_2025 || failed=$(expr $failed + 1)
testit "level_show_2025" level_show_2025 || failed=$(expr $failed + 1)
testit "check_32k_pages_2025" check_32k_pages_2025 || failed=$(expr $failed + 1)

cleanup_output_directories

exit $failed
