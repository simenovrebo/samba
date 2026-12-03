# domain management
#
# Copyright William Brown <william@blackhats.net.au> 2018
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

import ldb
import samba.getopt as options
from samba.auth import system_session
from samba.dcerpc import misc
from samba.functional_level import level_to_string
from samba.ndr import ndr_unpack
from samba.samdb import SamDB
from samba.netcmd import (
    Command,
    CommandError,
    SuperCommand,
    Option
)


class cmd_forest_show(Command):
    """Display forest settings.

    These settings control the behaviour of all domain controllers in this
    forest. This displays those settings from the replicated configuration
    partition.
    """

    synopsis = "%prog [options]"

    takes_optiongroups = {
        "sambaopts": options.SambaOptions,
        "versionopts": options.VersionOptions,
        "credopts": options.CredentialsOptions,
    }

    takes_options = [
        Option("-H", "--URL", help="LDB URL for database or target server",
               type=str, metavar="URL", dest="H"),
    ]

    def run(self, H=None, credopts=None, sambaopts=None, versionopts=None):
        lp = sambaopts.get_loadparm()
        creds = credopts.get_credentials(lp)

        samdb = SamDB(url=H, session_info=system_session(),
                      credentials=creds, lp=lp)

        domain_dn = samdb.domain_dn()
        object_dn = "%s,%s" % (self.objectdn, domain_dn)

        # Show all the settings we know how to set in the forest object!
        res = samdb.search(base=object_dn, scope=ldb.SCOPE_BASE,
                           attrs=self.attributes)

        # Now we just display these attributes. The value is that
        # we make them a bit prettier and human accessible.
        # There should only be one response!
        res_object = res[0]

        self.outf.write("Settings for %s\n" % object_dn)
        for attr in self.attributes:
            try:
                self.outf.write("%s: %s\n" % (attr, res_object[attr][0]))
            except KeyError:
                self.outf.write("%s: <NO VALUE>\n" % attr)


class cmd_forest_set(Command):
    """Modify forest settings.

    This will alter the setting specified to value.
    """

    attribute = None
    objectdn = None

    synopsis = "%prog value [options]"

    takes_optiongroups = {
        "sambaopts": options.SambaOptions,
        "versionopts": options.VersionOptions,
        "credopts": options.CredentialsOptions,
    }

    takes_options = [
        Option("-H", "--URL", help="LDB URL for database or target server",
               type=str, metavar="URL", dest="H"),
    ]

    takes_args = ["value"]

    def run(self, value, H=None, credopts=None, sambaopts=None, versionopts=None):
        lp = sambaopts.get_loadparm()
        creds = credopts.get_credentials(lp)

        samdb = SamDB(url=H, session_info=system_session(),
                      credentials=creds, lp=lp)

        domain_dn = samdb.domain_dn()
        object_dn = "%s,%s" % (self.objectdn, domain_dn)

        # Create the modification
        m = ldb.Message()
        m.dn = ldb.Dn(samdb, object_dn)
        m[self.attribute] = ldb.MessageElement(
            value, ldb.FLAG_MOD_REPLACE, self.attribute)

        samdb.modify(m)
        self.outf.write("set %s: %s\n" % (self.attribute, value))


# Then you override it for each setting name:

class cmd_forest_show_directory_service(cmd_forest_show):
    """Display Directory Service settings for the forest.

    These settings control how the Directory Service behaves on all domain
    controllers in the forest.
    """
    objectdn = "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration"
    attributes = ['dsheuristics']


class cmd_forest_set_directory_service_dsheuristics(cmd_forest_set):
    """Set the value of dsheuristics on the Directory Service.

    This value alters the behaviour of the Directory Service on all domain
    controllers in the forest. Documentation related to this parameter can be
    found here: https://msdn.microsoft.com/en-us/library/cc223560.aspx

    In summary each "character" of the number-string, controls a setting.
    A common setting is to set the value "2" in the 7th character. This controls
    anonymous search behaviour.

    Example: dsheuristics 0000002

    This would allow anonymous LDAP searches to the domain (you may still need
    to alter access controls to allow this).
    """
    objectdn = "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration"
    attribute = 'dsheuristics'


class cmd_forest_directory_service(SuperCommand):
    """Forest configuration partition management."""

    subcommands = {}
    subcommands["show"] = cmd_forest_show_directory_service()
    subcommands["dsheuristics"] = cmd_forest_set_directory_service_dsheuristics()


def optional_features(samdb):
    """Return the optional features of the forest (MS-ADTS 3.1.1.9)

    as a list of (dn, name, guid, required forest level, enabled)
    """
    config_dn = samdb.get_config_basedn()
    partitions_dn = "CN=Partitions,%s" % config_dn

    res = samdb.search(base=partitions_dn, scope=ldb.SCOPE_BASE,
                       attrs=["msDS-EnabledFeature"])
    enabled = set(str(ldb.Dn(samdb, str(v))).lower()
                  for v in res[0].get("msDS-EnabledFeature", []))

    res = samdb.search(base=config_dn, scope=ldb.SCOPE_SUBTREE,
                       expression="(objectClass=msDS-OptionalFeature)",
                       attrs=["cn", "msDS-OptionalFeatureGUID",
                              "msDS-RequiredForestBehaviorVersion"])
    features = []
    for msg in res:
        guid = str(ndr_unpack(misc.GUID,
                              msg["msDS-OptionalFeatureGUID"][0]))
        level = int(msg.get("msDS-RequiredForestBehaviorVersion",
                            [0])[0])
        features.append((msg.dn, str(msg["cn"][0]), guid, level,
                         str(msg.dn).lower() in enabled))
    return sorted(features, key=lambda f: f[1].lower())


class cmd_forest_optionalfeature_list(Command):
    """List the optional features of the forest.

    Shows the GUID of each optional feature, the forest functional level
    it requires and whether it is enabled in the forest.
    """

    synopsis = "%prog [options]"

    takes_optiongroups = {
        "sambaopts": options.SambaOptions,
        "versionopts": options.VersionOptions,
        "credopts": options.CredentialsOptions,
    }

    takes_options = [
        Option("-H", "--URL", help="LDB URL for database or target server",
               type=str, metavar="URL", dest="H"),
    ]

    def run(self, H=None, credopts=None, sambaopts=None, versionopts=None):
        lp = sambaopts.get_loadparm()
        creds = credopts.get_credentials(lp)

        samdb = SamDB(url=H, session_info=system_session(),
                      credentials=creds, lp=lp)

        for dn, name, guid, level, enabled in optional_features(samdb):
            self.outf.write("%s\n" % name)
            self.outf.write("    GUID: %s\n" % guid)
            self.outf.write("    Required forest functional level: %s\n" %
                            level_to_string(level))
            self.outf.write("    Enabled: %s\n" %
                            ("yes" if enabled else "no"))


class cmd_forest_optionalfeature_enable(Command):
    """Enable an optional feature in the forest.

    The feature is given by its name, as shown by
    'samba-tool forest optionalfeature list', or its GUID. Enabling an
    optional feature can't be undone.

    Samba can enable the "Database 32k Pages Feature" (on the Domain
    Naming Master, when the forest functional level is 2025 and all DCs
    advertise 32k pages in msDS-JetDBPageSize). Over LDAP the user needs
    the Manage-Optional-Features right on the Partitions container, which
    Enterprise Admins have. The "Recycle Bin Feature" can only be enabled
    against the local database.
    """

    synopsis = "%prog <feature> [options]"

    takes_optiongroups = {
        "sambaopts": options.SambaOptions,
        "versionopts": options.VersionOptions,
        "credopts": options.CredentialsOptions,
    }

    takes_options = [
        Option("-H", "--URL", help="LDB URL for database or target server",
               type=str, metavar="URL", dest="H"),
    ]

    takes_args = ["feature"]

    def run(self, feature, H=None, credopts=None, sambaopts=None,
            versionopts=None):
        lp = sambaopts.get_loadparm()
        creds = credopts.get_credentials(lp)

        samdb = SamDB(url=H, session_info=system_session(),
                      credentials=creds, lp=lp)

        found = None
        for f in optional_features(samdb):
            if feature.lower() in (f[1].lower(), f[2].lower()):
                found = f
                break
        if found is None:
            raise CommandError("Unknown optional feature '%s'" % feature)

        dn, name, guid, level, enabled = found
        if enabled:
            raise CommandError("%s is already enabled" % name)

        partitions_dn = "CN=Partitions,%s" % samdb.get_config_basedn()
        m = ldb.Message()
        m.dn = ldb.Dn(samdb, "")
        m["enableOptionalFeature"] = ldb.MessageElement(
            "%s:%s" % (partitions_dn, guid),
            ldb.FLAG_MOD_ADD,
            "enableOptionalFeature")
        try:
            samdb.modify(m)
        except ldb.LdbError as e:
            raise CommandError("Failed to enable %s" % name, e)

        self.outf.write("Enabled %s\n" % name)


class cmd_forest_optionalfeature(SuperCommand):
    """Optional feature management."""

    subcommands = {}
    subcommands["list"] = cmd_forest_optionalfeature_list()
    subcommands["enable"] = cmd_forest_optionalfeature_enable()


class cmd_forest(SuperCommand):
    """Forest management."""

    subcommands = {}
    subcommands["directory_service"] = cmd_forest_directory_service()
    subcommands["optionalfeature"] = cmd_forest_optionalfeature()
