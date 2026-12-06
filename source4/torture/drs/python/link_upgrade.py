#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# Tests replication of linked attribute values onto an object that
# still has links in the legacy (pre-FL2003, no metadata) format.
#
# Copyright (C) Samba Team 2026
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#

#
# Usage:
#  export DC1=dc1_dns_name
#  export DC2=dc2_dns_name
#  export SUBUNITRUN=$samba4srcdir/scripting/bin/subunitrun
#  PYTHONPATH="$PYTHONPATH:$samba4srcdir/torture/drs/python" $SUBUNITRUN \
#       link_upgrade -U"$DOMAIN/$DC_USERNAME"%"$DC_PASSWORD"
#
# This needs direct access to the sam.ldb of DC2, so it has to run in
# the ":local" variant of DC2's environment.
#

import drs_base
import samba.tests
import ldb

from samba import dsdb
from samba.auth import system_session
from samba.dcerpc import misc, security
from samba.ndr import ndr_unpack
from samba.samdb import SamDB


class DrsLinkUpgradeTestCase(drs_base.DrsBaseTestCase):
    """A Windows DC sends link values that were created before the
    forest reached FL2003 (which includes the ones dcpromo creates on
    the nTDSDSA object of the first DC of every forest) as plain
    attribute values without any metadata, and in no particular
    order. We store them like that, and convert them to the current
    format, sorted by target GUID, when the attribute is next
    changed. This checks that this also works when the change is a
    replicated link value."""

    def setUp(self):
        super(DrsLinkUpgradeTestCase, self).setUp()

        self.ou = samba.tests.create_test_ou(self.ldb_dc1,
                                             "test_link_upgrade")

        lp = self.get_loadparm()
        self.local_url = lp.samdb_url()
        self.local_dc2 = SamDB(url=self.local_url,
                               session_info=system_session(lp),
                               lp=lp)
        local_guid = self.local_dc2.get_ntds_GUID()
        remote_guid = self.ldb_dc2.get_ntds_GUID()
        self.assertEqual(local_guid, remote_guid,
                         "this test has to run in the :local "
                         "environment of DC2")

        # disable replication for the tests so we can control at what point
        # the DCs try to replicate
        self._disable_inbound_repl(self.dnsname_dc1)
        self._disable_inbound_repl(self.dnsname_dc2)

    def tearDown(self):
        self._enable_inbound_repl(self.dnsname_dc1)
        self._enable_inbound_repl(self.dnsname_dc2)
        self.ldb_dc1.delete(self.ou, ["tree_delete:1"])
        self._net_drs_replicate(DC=self.dnsname_dc2,
                                fromDC=self.dnsname_dc1)
        super(DrsLinkUpgradeTestCase, self).tearDown()

    def stored_members(self, group_dn):
        """Returns the member values as stored in the database of DC2,
        as a list of (packed target GUID, ldb.Dn) in stored order"""
        res = self.local_dc2.search(base=group_dn,
                                    scope=ldb.SCOPE_BASE,
                                    attrs=["member"],
                                    controls=["extended_dn:1:1",
                                              "reveal_internals:0",
                                              "show_deactivated_link:0"])
        self.assertEqual(len(res), 1)
        members = []
        for val in res[0].get("member", []):
            dn = ldb.Dn(self.local_dc2, val.decode("utf8"))
            members.append((dn.get_extended_component("GUID"), dn))
        return members

    def active_guids(self, members):
        active = set()
        for (guid, dn) in members:
            flags = dn.get_extended_component("RMD_FLAGS")
            if flags is not None and int(flags) & 1:
                continue
            active.add(guid)
        return active

    def assert_sorted_and_unique(self, members):
        guids = [guid for (guid, dn) in members]
        strs = [str(ndr_unpack(misc.GUID, guid)) for guid in guids]
        self.assertEqual(len(guids), len(set(guids)),
                         "duplicate link values: %s" % strs)
        self.assertEqual(guids, sorted(guids),
                         "link values not sorted by GUID: %s" % strs)

    def setup_legacy_links(self):
        """Creates a group with three members that DC2 stores as
        unsorted legacy links, and a user that is not a member yet.
        Returns the group DN and (packed GUID, DN, SID) of the
        users, sorted by GUID"""
        group_dn = "CN=grp,%s" % self.ou
        self.ldb_dc1.add({"dn": group_dn, "objectclass": "group"})

        # The stored order of link values is the memcmp() order of
        # the NDR packed GUID.
        users = []
        for i in range(4):
            user_dn = "CN=user%d,%s" % (i, self.ou)
            self.ldb_dc1.add({"dn": user_dn, "objectclass": "user"})
            res = self.ldb_dc1.search(base=user_dn,
                                      scope=ldb.SCOPE_BASE,
                                      attrs=["objectGUID", "objectSid"])
            sid = ndr_unpack(security.dom_sid, res[0]["objectSid"][0])
            users.append((res[0]["objectGUID"][0], user_dn, sid))
        users.sort()
        (lo, mid, hi, new) = users

        m = ldb.Message()
        m.dn = ldb.Dn(self.ldb_dc1, group_dn)
        m["member"] = ldb.MessageElement([lo[1], mid[1], hi[1]],
                                         ldb.FLAG_MOD_ADD,
                                         "member")
        self.ldb_dc1.modify(m)

        self._net_drs_replicate(DC=self.dnsname_dc2,
                                fromDC=self.dnsname_dc1)

        members = self.stored_members(group_dn)
        self.assertEqual([guid for (guid, dn) in members],
                         [lo[0], mid[0], hi[0]])

        # Turn the links on DC2 into legacy ones: no metadata, and
        # not sorted by GUID.
        legacy = []
        for (guid, user_dn, sid) in (hi, mid, lo):
            legacy.append("<GUID=%s>;<SID=%s>;%s" %
                          (ndr_unpack(misc.GUID, guid), sid, user_dn))
        m = ldb.Message()
        m.dn = ldb.Dn(self.local_dc2, group_dn)
        m["member"] = ldb.MessageElement(legacy,
                                         ldb.FLAG_MOD_REPLACE,
                                         "member")
        control = ("local_oid:%s:1" %
                   dsdb.DSDB_CONTROL_DBCHECK_FIX_DUPLICATE_LINKS)
        self.local_dc2.modify(m, controls=[control])

        members = self.stored_members(group_dn)
        self.assertEqual([guid for (guid, dn) in members],
                         [hi[0], mid[0], lo[0]])
        for (guid, dn) in members:
            self.assertIsNone(dn.get_extended_component("RMD_VERSION"),
                              "failed to set up a legacy link: %s" %
                              dn.extended_str())

        return (group_dn, lo, mid, hi, new)

    def modify_member(self, group_dn, flag, user_dn):
        m = ldb.Message()
        m.dn = ldb.Dn(self.ldb_dc1, group_dn)
        m["member"] = ldb.MessageElement(user_dn, flag, "member")
        self.ldb_dc1.modify(m)
        self._net_drs_replicate(DC=self.dnsname_dc2,
                                fromDC=self.dnsname_dc1)

    def test_replicated_link_onto_legacy_links(self):
        (group_dn, lo, mid, hi, new) = self.setup_legacy_links()

        # First round: a new link value arrives. This converts the
        # legacy values.
        self.modify_member(group_dn, ldb.FLAG_MOD_ADD, new[1])

        members = self.stored_members(group_dn)
        for (guid, dn) in members:
            self.assertIsNotNone(dn.get_extended_component("RMD_VERSION"),
                                 "link not converted: %s" %
                                 dn.extended_str())
        self.assertEqual(self.active_guids(members),
                         set([lo[0], mid[0], hi[0], new[0]]))
        self.assert_sorted_and_unique(members)

        # Second round: a change to one of the converted values
        # arrives. It has to be found, which takes a binary search
        # over the stored values.
        self.modify_member(group_dn, ldb.FLAG_MOD_DELETE, hi[1])

        members = self.stored_members(group_dn)
        self.assert_sorted_and_unique(members)
        self.assertEqual(self.active_guids(members),
                         set([lo[0], mid[0], new[0]]))

        (result, out, err) = self.runsubcmd("dbcheck",
                                            "-H", self.local_url,
                                            "--scope=sub",
                                            str(self.ou))
        self.assertCmdSuccess(result, out, err, "dbcheck found errors")

    def test_local_delete_of_legacy_link(self):
        (group_dn, lo, mid, hi, new) = self.setup_legacy_links()

        # An originating change on DC2 converts the legacy values
        # as well.
        m = ldb.Message()
        m.dn = ldb.Dn(self.ldb_dc2, group_dn)
        m["member"] = ldb.MessageElement(mid[1],
                                         ldb.FLAG_MOD_DELETE,
                                         "member")
        self.ldb_dc2.modify(m)

        members = self.stored_members(group_dn)
        for (guid, dn) in members:
            self.assertIsNotNone(dn.get_extended_component("RMD_VERSION"),
                                 "link not converted: %s" %
                                 dn.extended_str())
        self.assert_sorted_and_unique(members)
        self.assertEqual(self.active_guids(members),
                         set([lo[0], hi[0]]))

        (result, out, err) = self.runsubcmd("dbcheck",
                                            "-H", self.local_url,
                                            "--scope=sub",
                                            str(self.ou))
        self.assertCmdSuccess(result, out, err, "dbcheck found errors")
