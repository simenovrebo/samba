#!/bin/sh

if [ $# -lt 1 ]; then
	cat <<EOF
Usage: $0 PREFIX
EOF
	exit 1
fi

PREFIX="$1"
shift 1

. $(dirname $0)/subunit.sh

cleanup_output_directories()
{
	if [ -d $PREFIX/2012R2_schema ]; then
		rm -fr $PREFIX/2012R2_schema
	fi

	if [ -d $PREFIX/2008R2_schema ]; then
		rm -fr $PREFIX/2008R2_schema
	fi

	if [ -d $PREFIX/2019_schema ]; then
		rm -fr $PREFIX/2019_schema
	fi

	if [ -d $PREFIX/2025_schema ]; then
		rm -fr $PREFIX/2025_schema
	fi
	if [ -d $PREFIX/2016_schema ]; then
		rm -fr $PREFIX/2016_schema
	fi
}

PROVISION_OPTS="--use-ntvfs --host-ip6=::1 --host-ip=127.0.0.1"

provision_2012r2()
{
	$PYTHON $BINDIR/samba-tool domain provision $PROVISION_OPTS --domain=SAMBA --realm=w2012r2.samba.corp --targetdir=$PREFIX/2012R2_schema --base-schema=2012_R2 --adprep-level=SKIP
}

provision_2008r2()
{
	$PYTHON $BINDIR/samba-tool domain provision $PROVISION_OPTS --domain=SAMBA --realm=w2008r2.samba.corp --targetdir=$PREFIX/2008R2_schema --base-schema=2008_R2
}

provision_2008r2_old()
{
	$PYTHON $BINDIR/samba-tool domain provision $PROVISION_OPTS --domain=SAMBA --realm=w2008r2.samba.corp --targetdir=$PREFIX/2008R2_old_schema --base-schema=2008_R2_old
}

provision_2019()
{
	$PYTHON $BINDIR/samba-tool domain provision $PROVISION_OPTS --domain=SAMBA --realm=w2025.samba.corp --targetdir=$PREFIX/2019_schema --base-schema=2019
}

provision_2016()
{
	$PYTHON $BINDIR/samba-tool domain provision $PROVISION_OPTS --domain=SAMBA --realm=w2025.samba.corp --targetdir=$PREFIX/2016_schema --base-schema=2016
}

provision_2025()
{
	$PYTHON $BINDIR/samba-tool domain provision $PROVISION_OPTS --domain=SAMBA --realm=w2025.samba.corp --targetdir=$PREFIX/2025_schema --base-schema=2025
}

ldapcmp_ignore()
{

	IGNORE_ATTRS=$1

	# there's discrepancies between the SDDL strings in the adprep LDIF files
	# vs the 2012 schema, where one source will have ACE rights repeated, e.g.
	# "LOLO" in adprep vs "LO" in the schema
	IGNORE_ATTRS="$IGNORE_ATTRS,defaultSecurityDescriptor"

	# the adprep LDIF files updates these attributes for the DisplaySpecifiers
	# objects, but we don't have the 2012 DisplaySpecifiers documentation...
	IGNORE_ATTRS="$IGNORE_ATTRS,adminContextMenu,adminPropertyPages"

	$PYTHON $BINDIR/samba-tool ldapcmp tdb://$PREFIX/$2_schema/private/sam.ldb tdb://$PREFIX/$3_schema/private/sam.ldb --two --filter=$IGNORE_ATTRS --skip-missing-dn
}

ldapcmp_old()
{
	# the original 2008 schema we received from Microsoft was missing
	# descriptions and display names. This has been fixed up in the current
	# Microsoft schemas
	IGNORE_ATTRS="adminDescription,description,adminDisplayName,displayName"

	# we didn't get showInAdvancedViewOnly right on Samba
	IGNORE_ATTRS="$IGNORE_ATTRS,showInAdvancedViewOnly"

	ldapcmp_ignore "$IGNORE_ATTRS" "2008R2_old" "2012R2"
}

ldapcmp()
{
	# The adminDescription and adminDisplayName have been editorially
	# corrected in the 2012R2 schema but not in the adprep files.
	ldapcmp_ignore "adminDescription,adminDisplayName" "2008R2" "2012R2"
}

ldapcmp_2008R2_2008R2_old()
{
	# the original 2008 schema we received from Microsoft was missing
	# descriptions and display names. This has been fixed up in the current
	# Microsoft schemas
	IGNORE_ATTRS="adminDescription,description,adminDisplayName,displayName"

	# we didn't get showInAdvancedViewOnly right on Samba
	IGNORE_ATTRS="$IGNORE_ATTRS,showInAdvancedViewOnly"

	ldapcmp_ignore $IGNORE_ATTRS "2008R2" "2008R2_old"
}

schema_upgrade()
{
	$PYTHON $BINDIR/samba-tool domain schemaupgrade -H tdb://$PREFIX/2008R2_schema/private/sam.ldb --schema=2012_R2
}

ldapcmp_2019_2025()
{
	$PYTHON $BINDIR/samba-tool ldapcmp tdb://$PREFIX/2019_schema/private/sam.ldb tdb://$PREFIX/2025_schema/private/sam.ldb --two --skip-missing-dn
}

# ldapcmp --skip-missing-dn does not notice objects that exist on only
# one side, so look for the objects added by Sch89-Sch91 explicitly:
# the dMSA class, the new extended right, the 32k pages optional
# feature and the dMSA class in the appliesTo of Send-As.
count_2025_objects()
{
	ldbsearch="ldbsearch"
	if [ -x "$BINDIR/ldbsearch" ]; then
		ldbsearch="$BINDIR/ldbsearch"
	fi

	sam="$PREFIX/$1_schema/private/sam.ldb"
	config="CN=Configuration,DC=w2025,DC=samba,DC=corp"
	schema="CN=Schema,$config"

	# the schema partition is not part of a subtree search of the
	# configuration partition
	expr="(|(cn=Validated-MS-DS-JetDB-Page-Size)"
	expr="$expr(cn=Database 32k Pages Feature)"
	expr="$expr(&(cn=Send-As)(appliesTo=0feb936f-47b3-49f2-9386-1dedc2c23765)))"
	out=$($ldbsearch -H "$sam" -b "$config" "$expr" dn)

	expr="(cn=ms-DS-Delegated-Managed-Service-Account)"
	out="$out
$($ldbsearch -H "$sam" -b "$schema" "$expr" dn)"

	found=$(echo "$out" | grep -c "^dn: ")

	if [ "$found" -eq "$2" ]; then
		return 0
	fi

	echo "Fail: found $found of the 2025 objects in $1, expected $2"
	echo "$out"
	return 1
}

# The "2016" base schema already contains the changes of Sch88, which
# the upgrade to 2019 (objectVersion 88) applies
schema_upgrade_2016_2019()
{
	$PYTHON $BINDIR/samba-tool domain schemaupgrade -H tdb://$PREFIX/2016_schema/private/sam.ldb --schema=2019
}

check_object_version()
{
	ldbsearch="ldbsearch"
	if [ -x "$BINDIR/ldbsearch" ]; then
		ldbsearch="$BINDIR/ldbsearch"
	fi

	sam="$PREFIX/$1_schema/private/sam.ldb"
	schema="CN=Schema,CN=Configuration,DC=w2025,DC=samba,DC=corp"
	out=$($ldbsearch -H "$sam" --scope=base -b "$schema" objectVersion)
	if echo "$out" | grep -q "^objectVersion: $2\$"; then
		return 0
	fi

	echo "Fail: expected objectVersion $2 in $1"
	echo "$out"
	return 1
}

# The defaultSecurityDescriptor of the samDomain and domainDNS classes
# contains a fixed domain SID, which differs between the v1803 files
# (used by "2016") and the v1903 files (used by "2019"). The upgrade
# doesn't change it.
ldapcmp_2016_2019()
{
	$PYTHON $BINDIR/samba-tool ldapcmp tdb://$PREFIX/2016_schema/private/sam.ldb tdb://$PREFIX/2019_schema/private/sam.ldb --two --skip-missing-dn --filter=defaultSecurityDescriptor
}

schema_upgrade_2019_2025()
{
	$PYTHON $BINDIR/samba-tool domain schemaupgrade -H tdb://$PREFIX/2019_schema/private/sam.ldb --schema=2025
}

schema_upgrade_old()
{
	$PYTHON $BINDIR/samba-tool domain schemaupgrade -H tdb://$PREFIX/2008R2_old_schema/private/sam.ldb --schema=2012_R2
}

# double-check we cleaned up from the last test run
cleanup_output_directories

# Provision 2 DCs, one based on the 2008R2 schema and one using 2012R2
testit "provision_2008R2_schema" provision_2008r2
testit "provision_2008R2_old_schema" provision_2008r2_old
testit "provision_2012R2_schema" provision_2012r2

# we expect the 2 schemas to be different
testit_expect_failure "expect_schema_differences" ldapcmp

# check that the 2 schemas are now the same, ignoring Samba bugs
testit "check_2008R2_2008R2_schemas_same" ldapcmp_2008R2_2008R2_old

# upgrade the 2008 schema to 2012
testit "schema_upgrade" schema_upgrade

# check that the 2 schemas are now the same
testit "check_schemas_same" ldapcmp

# upgrade the 2008 schema to 2012
testit "schema_upgrade_old" schema_upgrade_old

# check that the 2 schemas are now the same, ignoring Samba bugs
testit "check_schemas_same_old" ldapcmp_old

# Provision with the 2019 and the 2025 schema, upgrade 2019 to 2025
testit "provision_2019_schema" provision_2019

# Upgrade 2016 to 2019, before 2019 is upgraded to 2025 below
testit "provision_2016_schema" provision_2016
testit "check_object_version_2016" check_object_version 2016 87
testit "schema_upgrade_2016_2019" schema_upgrade_2016_2019
testit "check_object_version_2016_2019" check_object_version 2016 88
testit "check_schemas_same_2016_2019" ldapcmp_2016_2019

testit "provision_2025_schema" provision_2025

testit "count_2025_objects_in_2019" count_2025_objects 2019 0
testit "count_2025_objects_in_2025" count_2025_objects 2025 4

testit_expect_failure "expect_schema_differences_2019_2025" ldapcmp_2019_2025

testit "schema_upgrade_2019_2025" schema_upgrade_2019_2025

testit "count_2025_objects_after_upgrade" count_2025_objects 2019 4
testit "check_schemas_same_2019_2025" ldapcmp_2019_2025

cleanup_output_directories

exit $failed
