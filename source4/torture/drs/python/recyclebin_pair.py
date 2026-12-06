#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# Tests for two DCs that have the Recycle Bin enabled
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
#  PYTHONPATH="$PYTHONPATH:$samba4srcdir/torture/drs/python" \
#      $SUBUNITRUN recyclebin_pair -U"$DOMAIN/$DC_USERNAME"%"$DC_PASSWORD"
#

import drs_base
import samba.tests
import ldb
import os
import random
import shutil
import tempfile

from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB

RECYCLE_BIN_FEATURE = "CN=Recycle Bin Feature,CN=Optional Features"


class DrsRecycleBinPairTestCase(drs_base.DrsBaseTestCase):
    """The Recycle Bin was enabled on DC1 when DC2 was already its
    replication partner, and both were running"""

    def setUp(self):
        super(DrsRecycleBinPairTestCase, self).setUp()

        self.ou = samba.tests.create_test_ou(self.ldb_dc1,
                                             "test_recyclebin_pair")
        self.servers_dn = ("CN=Servers,CN=Default-First-Site-Name,"
                           "CN=Sites,%s" % self.config_dn)
        self.config_objects = []

        # disable replication for the tests so we can control at what point
        # the DCs try to replicate
        self._disable_inbound_repl(self.dnsname_dc1)
        self._disable_inbound_repl(self.dnsname_dc2)

        self.sync_config()
        self.sync_domain()

    def tearDown(self):
        for dn in self.config_objects:
            try:
                self.ldb_dc1.delete(dn)
            except ldb.LdbError as e:
                (enum, estr) = e.args
                if enum != ldb.ERR_NO_SUCH_OBJECT:
                    raise
        self.ldb_dc1.delete(self.ou, ["tree_delete:1"])
        self.sync_config()
        self.sync_domain()
        self._enable_inbound_repl(self.dnsname_dc1)
        self._enable_inbound_repl(self.dnsname_dc2)
        super(DrsRecycleBinPairTestCase, self).tearDown()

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

    def enabled_features(self, samdb, dn):
        res = samdb.search(base=dn, scope=ldb.SCOPE_BASE,
                           attrs=["msDS-EnabledFeature"])
        self.assertEqual(len(res), 1)
        return [str(x).lower() for x in res[0].get("msDS-EnabledFeature", [])]

    def deleted_object(self, samdb, guid, attrs):
        res = samdb.search(base="<GUID=%s>" % guid,
                           scope=ldb.SCOPE_BASE,
                           attrs=attrs + ["isDeleted", "isRecycled"],
                           controls=["show_recycled:1"])
        self.assertEqual(len(res), 1)
        return res[0]

    def stored_links(self, samdb, guid, attr):
        """Returns the values of a linked attribute as they are stored,
        including the ones to and from deleted objects"""
        res = samdb.search(base="<GUID=%s>" % guid,
                           scope=ldb.SCOPE_BASE,
                           attrs=[attr],
                           controls=["extended_dn:1:1",
                                     "show_recycled:1",
                                     "show_deactivated_link:0",
                                     "reveal_internals:0"])
        self.assertEqual(len(res), 1)
        if attr not in res[0]:
            return []
        return [ldb.Dn(samdb, str(v)) for v in res[0][attr]]

    def test_enabled_on_both(self):
        """The forest has the Recycle Bin, and each DC has enabled it for
        itself (EnableRecycleBin() in MS-DRSR 4.1.10.6.2)"""
        feature = ("%s,CN=Directory Service,CN=Windows NT,CN=Services,%s" %
                   (RECYCLE_BIN_FEATURE, self.config_dn)).lower()
        partitions_dn = "CN=Partitions,%s" % self.config_dn

        for samdb in (self.ldb_dc1, self.ldb_dc2):
            name = samdb.host_dns_name()
            ntds_dn = samdb.get_dsServiceName()
            self.assertEqual(self.enabled_features(samdb, partitions_dn),
                             [feature],
                             "CN=Partitions on %s" % name)
            self.assertEqual(self.enabled_features(samdb, ntds_dn),
                             [feature],
                             "own nTDSDSA on %s" % name)

    def check_delete(self, from_samdb, sync):
        rand = random.randint(1, 10000000)
        dn = "CN=rbpair-%d,%s" % (rand, self.ou)
        from_samdb.add({"dn": dn,
                        "objectclass": "user",
                        "sAMAccountName": "rbpair-%d" % rand,
                        "description": "kept in the recycle bin"})
        guid = self.get_guid(from_samdb, dn)
        sync()
        from_samdb.delete(dn)
        sync()

        for samdb in (self.ldb_dc1, self.ldb_dc2):
            name = samdb.host_dns_name()
            msg = self.deleted_object(samdb, guid, ["description"])
            self.assertEqual(str(msg["isDeleted"][0]), "TRUE", name)
            self.assertNotIn("isRecycled", msg, name)
            self.assertEqual(str(msg["description"][0]),
                             "kept in the recycle bin",
                             name)

    def test_delete_on_dc1(self):
        """An object deleted on DC1 is a deleted-object on DC2 too, not a
        recycled-object"""
        self.check_delete(self.ldb_dc1, self.sync_domain)

    def test_delete_on_dc2(self):
        """An object deleted on DC2, which got the Recycle Bin by
        replication, is a deleted-object on DC1 too"""
        def sync():
            self._net_drs_replicate(DC=self.dnsname_dc1,
                                    fromDC=self.dnsname_dc2,
                                    nc_dn=self.domain_dn)
        self.check_delete(self.ldb_dc2, sync)

    def test_cross_nc_link_to_deleted_target(self):
        """A link that DC2 replicated before its target, an object of
        another naming context, is kept when the target is deleted, and
        names the deleted-object"""
        rand = random.randint(1, 10000000)
        target_dn = "OU=target-%d,%s" % (rand, self.ou)
        source_dn = "CN=rbpair-%d,%s" % (rand, self.servers_dn)

        self.ldb_dc1.add({"dn": target_dn,
                          "objectclass": "organizationalUnit"})
        self.ldb_dc1.add({"dn": source_dn,
                          "objectclass": "server",
                          "serverReference": target_dn})
        self.config_objects.append(source_dn)
        source_guid = self.get_guid(self.ldb_dc1, source_dn)
        target_guid = self.get_guid(self.ldb_dc1, target_dn)

        # DC2 gets the link, but not yet the target
        self.sync_config()
        links = self.stored_links(self.ldb_dc2, source_guid,
                                  "serverReference")
        self.assertEqual(len(links), 1)
        res = self.ldb_dc2.search(base=self.domain_dn,
                                  scope=ldb.SCOPE_SUBTREE,
                                  expression="(objectGUID=%s)" % target_guid,
                                  attrs=[])
        self.assertEqual(len(res), 0, "DC2 already has the target")

        self.sync_domain()
        self.ldb_dc1.delete(target_dn)
        self.sync_domain()

        for samdb in (self.ldb_dc1, self.ldb_dc2):
            name = samdb.host_dns_name()
            msg = self.deleted_object(samdb, target_guid, [])
            self.assertNotIn("isRecycled", msg, name)

            links = self.stored_links(samdb, source_guid, "serverReference")
            self.assertEqual([x.get_linearized() for x in links],
                             [str(msg.dn)],
                             "wrong serverReference on %s" % name)

            links = self.stored_links(samdb, target_guid,
                                      "serverReferenceBL")
            self.assertEqual([x.get_linearized() for x in links],
                             [source_dn],
                             "wrong serverReferenceBL on %s" % name)

            # but the link is not visible
            res = samdb.search(base=source_dn,
                               scope=ldb.SCOPE_BASE,
                               attrs=["serverReference"])
            self.assertNotIn("serverReference", res[0], name)

    def test_clone_keeps_deleted_objects(self):
        """A new replica of a DC with the Recycle Bin gets the
        deleted-objects of the configuration NC as they are, although
        CN=Partitions, which says that the forest has the Recycle Bin,
        is replicated after them"""
        rand = random.randint(1, 10000000)
        dn = "CN=rbclone-%d,%s" % (rand, self.servers_dn)
        self.ldb_dc1.add({"dn": dn,
                          "objectclass": "server",
                          "dNSHostName": "rbclone-%d.example.com" % rand})
        guid = self.get_guid(self.ldb_dc1, dn)
        self.ldb_dc1.delete(dn)

        msg = self.deleted_object(self.ldb_dc1, guid, ["dNSHostName"])
        self.assertNotIn("isRecycled", msg)
        self.assertIn("dNSHostName", msg)

        creds = self.get_credentials()
        cmdline_creds = "-U%s/%s%%%s" % (creds.get_domain(),
                                         creds.get_username(),
                                         creds.get_password())
        realm = self.ldb_dc1.domain_dns_name()
        targetdir = tempfile.mkdtemp(dir=self.tempdir)
        self.addCleanup(shutil.rmtree, targetdir)

        self.check_output("samba-tool drs clone-dc-database %s --server=%s "
                          "%s --targetdir=%s" %
                          (realm, self.dnsname_dc1, cmdline_creds, targetdir))

        lp = LoadParm()
        lp.load(os.path.join(targetdir, "etc", "smb.conf"))
        clone = SamDB(url=os.path.join(targetdir, "private", "sam.ldb"),
                      session_info=system_session(),
                      lp=lp)
        msg = self.deleted_object(clone, guid, ["dNSHostName"])
        self.assertEqual(str(msg["isDeleted"][0]), "TRUE")
        self.assertNotIn("isRecycled", msg)
        self.assertIn("dNSHostName", msg)
