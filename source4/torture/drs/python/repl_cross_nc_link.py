#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# Tests the replication of a linked attribute value whose target is in
# another naming context that the destination DC has not replicated yet.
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
#       repl_cross_nc_link -U"$DOMAIN/$DC_USERNAME"%"$DC_PASSWORD"
#

import drs_base
import samba.tests
import ldb
import random


class DrsReplicaCrossNcLinkTestCase(drs_base.DrsBaseTestCase):
    """A DC join creates the computer object in the domain NC and the
    server object in the configuration NC, with a serverReference link
    from the server to the computer. Another DC can replicate the
    configuration NC before the domain NC, and so gets the link before
    its target."""

    def setUp(self):
        super(DrsReplicaCrossNcLinkTestCase, self).setUp()

        self.ou = samba.tests.create_test_ou(self.ldb_dc1,
                                             "test_cross_nc_link")
        self.servers_dn = ("CN=Servers,CN=Default-First-Site-Name,"
                           "CN=Sites,%s" % self.config_dn)
        self.source_dn = None

        # disable replication for the tests so we can control at what point
        # the DCs try to replicate
        self._disable_inbound_repl(self.dnsname_dc1)
        self._disable_inbound_repl(self.dnsname_dc2)

        # get DC2 in sync before we start
        self.sync_config()
        self.sync_domain()

    def tearDown(self):
        if self.source_dn is not None:
            self.ldb_dc1.delete(self.source_dn)
        self.ldb_dc1.delete(self.ou, ["tree_delete:1"])
        self.sync_config()
        self.sync_domain()
        self._enable_inbound_repl(self.dnsname_dc1)
        self._enable_inbound_repl(self.dnsname_dc2)
        super(DrsReplicaCrossNcLinkTestCase, self).tearDown()

    def sync_config(self):
        self._net_drs_replicate(DC=self.dnsname_dc2,
                                fromDC=self.dnsname_dc1,
                                nc_dn=self.config_dn)

    def sync_domain(self):
        self._net_drs_replicate(DC=self.dnsname_dc2,
                                fromDC=self.dnsname_dc1,
                                nc_dn=self.domain_dn)

    def get_guid(self, samdb, dn):
        res = samdb.search(base=dn, attrs=["objectGUID"],
                           scope=ldb.SCOPE_BASE)
        return self._GUID_string(res[0]["objectGUID"][0])

    def stored_links(self, samdb, guid, attr):
        """Returns the values of a linked attribute as they are stored,
        including the ones to and from deleted objects"""
        res = samdb.search(base="<GUID=%s>" % guid,
                           scope=ldb.SCOPE_BASE,
                           attrs=[attr],
                           controls=["extended_dn:1:1",
                                     "show_recycled:1",
                                     "reveal_internals:0"])
        self.assertEqual(len(res), 1)
        if attr not in res[0]:
            return []
        return [ldb.Dn(samdb, str(v)) for v in res[0][attr]]

    def link_before_target(self):
        """Makes DC2 replicate a link before the target of the link"""
        rand = random.randint(1, 10000000)
        target_dn = "OU=target-%d,%s" % (rand, self.ou)
        source_dn = "CN=crossnc-%d,%s" % (rand, self.servers_dn)

        self.ldb_dc1.add({"dn": target_dn,
                          "objectclass": "organizationalUnit"})
        self.ldb_dc1.add({"dn": source_dn,
                          "objectclass": "server",
                          "serverReference": target_dn})
        self.source_dn = source_dn
        self.source_guid = self.get_guid(self.ldb_dc1, source_dn)
        self.target_guid = self.get_guid(self.ldb_dc1, target_dn)

        # DC2 gets the link, but not yet the target
        self.sync_config()

        links = self.stored_links(self.ldb_dc2, self.source_guid,
                                  "serverReference")
        self.assertEqual(len(links), 1)
        self.assertEqual(
            self._GUID_string(links[0].get_extended_component("GUID")),
            self.target_guid)
        res = self.ldb_dc2.search(base=self.domain_dn,
                                  scope=ldb.SCOPE_SUBTREE,
                                  expression="(objectGUID=%s)" %
                                  self.target_guid,
                                  attrs=[])
        self.assertEqual(len(res), 0, "DC2 already has the target")

        # and now the target
        self.sync_domain()

        return target_dn

    def test_backlink(self):
        """The target gets its backlink when it arrives"""
        self.link_before_target()

        for samdb in (self.ldb_dc1, self.ldb_dc2):
            links = self.stored_links(samdb, self.target_guid,
                                      "serverReferenceBL")
            self.assertEqual([x.get_linearized() for x in links],
                             [self.source_dn],
                             "wrong serverReferenceBL on %s" %
                             samdb.host_dns_name())
            self.assertEqual(
                self._GUID_string(links[0].get_extended_component("GUID")),
                self.source_guid)

    def test_link_removed(self):
        """The target gets no backlink for a link that is gone when it
        arrives"""
        rand = random.randint(1, 10000000)
        target_dn = "OU=target-%d,%s" % (rand, self.ou)
        source_dn = "CN=crossnc-%d,%s" % (rand, self.servers_dn)

        self.ldb_dc1.add({"dn": target_dn,
                          "objectclass": "organizationalUnit"})
        self.ldb_dc1.add({"dn": source_dn,
                          "objectclass": "server",
                          "serverReference": target_dn})
        self.source_dn = source_dn
        source_guid = self.get_guid(self.ldb_dc1, source_dn)
        target_guid = self.get_guid(self.ldb_dc1, target_dn)

        self.sync_config()
        links = self.stored_links(self.ldb_dc2, source_guid,
                                  "serverReference")
        self.assertEqual(len(links), 1)

        m = ldb.Message()
        m.dn = ldb.Dn(self.ldb_dc1, source_dn)
        m["serverReference"] = ldb.MessageElement(target_dn,
                                                  ldb.FLAG_MOD_DELETE,
                                                  "serverReference")
        self.ldb_dc1.modify(m)

        self.sync_config()
        self.sync_domain()

        for samdb in (self.ldb_dc1, self.ldb_dc2):
            links = self.stored_links(samdb, target_guid,
                                      "serverReferenceBL")
            self.assertEqual(links, [],
                             "unexpected serverReferenceBL on %s" %
                             samdb.host_dns_name())

    def test_rename_target(self):
        """The link follows a rename of its target"""
        target_dn = self.link_before_target()

        new_dn = target_dn.replace("OU=target-", "OU=renamed-")
        self.ldb_dc1.rename(target_dn, new_dn)
        self.sync_domain()

        for samdb in (self.ldb_dc1, self.ldb_dc2):
            links = self.stored_links(samdb, self.source_guid,
                                      "serverReference")
            self.assertEqual([x.get_linearized() for x in links],
                             [new_dn],
                             "wrong serverReference on %s" %
                             samdb.host_dns_name())

    def test_delete_target(self):
        """The link is removed when its target is deleted"""
        target_dn = self.link_before_target()

        self.ldb_dc1.delete(target_dn)
        self.sync_domain()

        for samdb in (self.ldb_dc1, self.ldb_dc2):
            res = samdb.search(base="<GUID=%s>" % self.source_guid,
                               scope=ldb.SCOPE_BASE,
                               attrs=["serverReference"])
            self.assertEqual(len(res), 1)
            self.assertNotIn("serverReference", res[0],
                             "%s still has the serverReference" %
                             samdb.host_dns_name())
