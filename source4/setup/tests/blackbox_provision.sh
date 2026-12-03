#!/bin/sh

if [ $# -lt 1 ]; then
	cat <<EOF
Usage: blackbox_provision.sh PREFIX
EOF
	exit 1
fi

PREFIX="$1"
shift 1

. $(dirname $0)/../../../testprogs/blackbox/subunit.sh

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

#Prepare an empty smb.conf to ensure it is overwritten
rm -rf $PREFIX/simple-default
mkdir -p $PREFIX/simple-default/etc
touch $PREFIX/simple-default/etc/smb.conf
testit "simple-default" $PYTHON $BINDIR/samba-tool domain provision --domain=FOO --realm=foo.example.com --targetdir=$PREFIX/simple-default --use-ntvfs
#And try with just whitespace
rm -rf $PREFIX/simple-dc
mkdir -p $PREFIX/simple-dc/etc
echo "  " >$PREFIX/simple-dc/etc/smb.conf
testit "simple-dc" $PYTHON $BINDIR/samba-tool domain provision --server-role="dc" --domain=FOO --realm=foo.example.com --domain-sid=S-1-5-21-4177067393-1453636373-93818738 --targetdir=$PREFIX/simple-dc --use-ntvfs
#The rest of these tests are with no smb.conf file present

rm -rf $PREFIX/simple-dc
testit "simple-dc-guids" $PYTHON $BINDIR/samba-tool domain provision --server-role="dc" --domain=FOO --realm=foo.example.com --domain-sid=S-1-5-21-4177067393-1453636373-93818738 --domain-guid=6054d36d-2bfd-44f1-a9cd-32cfbb06480b --ntds-guid=b838f255-c8aa-4fe8-9402-b7d61ca3bd1b --invocationid=6d4cff9a-2bbf-4b4c-98a2-36242ddb0bd6 --targetdir=$PREFIX/simple-dc --use-ntvfs
rm -rf $PREFIX/simple-dc-2008r2-schema
testit "simple-dc-2008r2-schema" $PYTHON $BINDIR/samba-tool domain provision --server-role="dc" --domain=FOO --realm=foo.example.com --targetdir=$PREFIX/simple-dc-2008r2-schema --use-ntvfs --base-schema=2008_R2
rm -rf $PREFIX/simple-dc-2008r2-schema-adprep
testit "simple-dc-2008r2-schema-adprep" $PYTHON $BINDIR/samba-tool domain provision --server-role="dc" --domain=FOO --realm=foo.example.com --targetdir=$PREFIX/simple-dc-2008r2-schema-adprep --use-ntvfs --base-schema=2008_R2 --adprep-level=2008_R2
rm -rf $PREFIX/simple-dc-2012-schema
testit "simple-dc-2012-schema" $PYTHON $BINDIR/samba-tool domain provision --server-role="dc" --domain=FOO --realm=foo.example.com --targetdir=$PREFIX/simple-dc-2012-schema --use-ntvfs --base-schema=2012
rm -rf $PREFIX/simple-dc-2012r2-schema
testit "simple-dc-2012r2-schema" $PYTHON $BINDIR/samba-tool domain provision --server-role="dc" --domain=FOO --realm=foo.example.com --targetdir=$PREFIX/simple-dc-2012r2-schema --use-ntvfs --base-schema=2012_R2
rm -rf $PREFIX/simple-dc-2016-schema
testit "simple-dc-2016-schema" $PYTHON $BINDIR/samba-tool domain provision --server-role="dc" --domain=FOO --realm=foo.example.com --targetdir=$PREFIX/simple-dc-2016-schema --use-ntvfs --base-schema=2016
rm -rf $PREFIX/simple-dc-2019-schema
testit "simple-dc-2019-schema" $PYTHON $BINDIR/samba-tool domain provision --server-role="dc" --domain=FOO --realm=foo.example.com --targetdir=$PREFIX/simple-dc-2019-schema --use-ntvfs --base-schema=2019
rm -rf $PREFIX/simple-dc-2025-schema
testit "simple-dc-2025-schema" $PYTHON $BINDIR/samba-tool domain provision --server-role="dc" --domain=FOO --realm=foo.example.com --targetdir=$PREFIX/simple-dc-2025-schema --use-ntvfs --base-schema=2025
# testit splits its arguments at spaces, so the options with spaces
# need a function
provision_2025()
{
	dir="$1"
	shift 1

	rm -rf "$PREFIX/$dir"
	$PYTHON $BINDIR/samba-tool domain provision --server-role="dc" \
		--domain=FOO --realm=foo.example.com \
		--targetdir="$PREFIX/$dir" --use-ntvfs \
		--function-level=2025 "$@"
}

provision_2025_level()
{
	provision_2025 simple-dc-2025-level --base-schema=2025 \
		--option="ad dc functional level = 2025"
}

# functional level 2025 needs "ad dc functional level = 2025" ...
provision_2025_level_no_option()
{
	expect_error "higher than its actual DC function level" \
		provision_2025 simple-dc-2025-level-no-option --base-schema=2025
}

# ... and the 2025 schema
provision_2025_level_2019_schema()
{
	expect_error "incompatible with base_schema" \
		provision_2025 simple-dc-2025-level-2019-schema \
		--base-schema=2019 \
		--option="ad dc functional level = 2025"
}

testit "simple-dc-2025-level" provision_2025_level
testit "simple-dc-2025-level-no-option" provision_2025_level_no_option
testit "simple-dc-2025-level-2019-schema" provision_2025_level_2019_schema
rm -rf $PREFIX/simple-member
testit "simple-member" $PYTHON $BINDIR/samba-tool domain provision --server-role="member" --domain=FOO --realm=foo.example.com --targetdir=$PREFIX/simple-member --use-ntvfs
rm -rf $PREFIX/simple-standalone
testit "simple-standalone" $PYTHON $BINDIR/samba-tool domain provision --server-role="standalone" --domain=FOO --realm=foo.example.com --targetdir=$PREFIX/simple-standalone --use-ntvfs
rm -rf $PREFIX/blank-dc
testit "blank-dc" $PYTHON $BINDIR/samba-tool domain provision --server-role="dc" --domain=FOO --realm=foo.example.com --domain-sid=S-1-5-21-4177067393-1453636373-93818738 --targetdir=$PREFIX/blank-dc --blank --use-ntvfs

reprovision()
{
	$PYTHON $BINDIR/samba-tool domain provision --domain=FOO --realm=foo.example.com --targetdir="$PREFIX/simple-default" --use-ntvfs
}

testit "reprovision" reprovision

V_2008_R2=47
V_2012=56
V_2012_R2=69
V_2016=87
V_2019=88
V_2025=91

check_baseschema()
{
	ldbsearch="ldbsearch"
	if [ -x "$BINDIR/ldbsearch" ]; then
		ldbsearch="$BINDIR/ldbsearch"
	fi

	base=$($ldbsearch -H $PREFIX/$1/private/sam.ldb --scope=base dn)
	dom=$(echo "$base" | grep "dn: " | cut -d " " -f 2)

	if [ -z "$dom" ]; then
		echo "Unexpected ldbsearch output: $base"
	fi

	version=$($ldbsearch -H $PREFIX/$1/private/sam.ldb --scope=base \
		"objectVersion" -b "CN=SCHEMA,CN=CONFIGURATION,$dom")
	version_num=$(echo "$version" | grep "objectVersion: " | cut -d " " -f 2)

	if [ "$version_num" -eq "$2" ]; then
		return 0
	fi

	echo "Fail: schema version $version_num != $2"
	return 1
}

check_level()
{
	ldbsearch="ldbsearch"
	if [ -x "$BINDIR/ldbsearch" ]; then
		ldbsearch="$BINDIR/ldbsearch"
	fi

	sam="$PREFIX/$1/private/sam.ldb"
	dom="DC=foo,DC=example,DC=com"
	config="CN=Configuration,$dom"

	# the domain, the forest (CN=Partitions) and the DC (nTDSDSA)
	out=$($ldbsearch -H "$sam" --scope=base -b "$dom" msDS-Behavior-Version)
	out="$out
$($ldbsearch -H "$sam" --scope=base -b "CN=Partitions,$config" msDS-Behavior-Version)"
	out="$out
$($ldbsearch -H "$sam" -b "CN=Sites,$config" "(objectClass=nTDSDSA)" msDS-Behavior-Version)"

	found=$(echo "$out" | grep -c "^msDS-Behavior-Version: $2\$")
	if [ "$found" -eq 3 ]; then
		return 0
	fi

	echo "Fail: expected msDS-Behavior-Version $2 three times"
	echo "$out"
	return 1
}

testit "functional level simple-dc-2025-level" check_level simple-dc-2025-level 10

tname="schema version"
testit "$tname simple-default" check_baseschema simple-default $V_2019
testit "$tname simple-dc" check_baseschema simple-dc $V_2019
testit "$tname simple-member" check_baseschema simple-member $V_2019
testit "$tname simple-standalone" check_baseschema simple-standalone $V_2019
testit "$tname simple-dc-2008r2-schema" check_baseschema simple-dc-2008r2-schema $V_2008_R2
testit "$tname simple-dc-2008r2-schema-adprep" check_baseschema simple-dc-2008r2-schema-adprep $V_2008_R2
testit "$tname simple-dc-2012-schema" check_baseschema simple-dc-2012-schema $V_2012
testit "$tname simple-dc-2012r2-schema" check_baseschema simple-dc-2012r2-schema $V_2012_R2
testit "$tname simple-dc-2016-schema" check_baseschema simple-dc-2016-schema $V_2016
testit "$tname simple-dc-2019-schema" check_baseschema simple-dc-2019-schema $V_2019
testit "$tname simple-dc-2025-schema" check_baseschema simple-dc-2025-schema $V_2025
testit "$tname simple-dc-2025-level" check_baseschema simple-dc-2025-level $V_2025

rm -rf $PREFIX/simple-default
rm -rf $PREFIX/simple-dc
rm -rf $PREFIX/blank-dc
rm -rf $PREFIX/simple-member
rm -rf $PREFIX/simple-standalone
rm -rf $PREFIX/partitions-only-dc
rm -rf $PREFIX/simple-dc-2008r2-schema
rm -rf $PREFIX/simple-dc-2008r2-schema-adprep
rm -rf $PREFIX/simple-dc-2012-schema
rm -rf $PREFIX/simple-dc-2012r2-schema
rm -rf $PREFIX/simple-dc-2016-schema
rm -rf $PREFIX/simple-dc-2019-schema
rm -rf $PREFIX/simple-dc-2025-schema
rm -rf $PREFIX/simple-dc-2025-level
rm -rf $PREFIX/simple-dc-2025-level-no-option
rm -rf $PREFIX/simple-dc-2025-level-2019-schema

exit $failed
