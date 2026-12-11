import argparse
import os
import json
import yaml
import shutil
import re
import hashlib
import tarfile
import tempfile
from logging import getLogger, config
from ansible.cli.galaxy import GalaxyCLI
from ansible.cli.galaxy import validate_collection_path
from ansible.galaxy.dependency_resolution.dataclasses import Candidate
from ansible.errors import AnsibleError
from ansible.galaxy.api import GalaxyError, _urljoin
from ansible.galaxy.collection.concrete_artifact_manager import (
    ConcreteArtifactsManager,
)
from ansible.module_utils._text import to_text, to_bytes
from ansible.galaxy.collection import _resolve_depenency_map
from ansible import context

logger = getLogger(__name__)
with open('log_config.json', 'r') as f:
    log_conf = json.load(f)
config.dictConfig(log_conf)


class CollectionDependencyAnalyzer:
    def __init__(self, requirements_file, tmp_dir, policy):
        logger.info("init CollectionDependencyAnalyzer")
        self.requirements_file = GalaxyCLI._resolve_path(requirements_file)
        self.policy = GalaxyCLI._resolve_path(policy)
        if tmp_dir != "" and tmp_dir is not None:
            self.tmp_dir = GalaxyCLI._resolve_path(tmp_dir)
        else:
            tmp = os.path.join(os.getcwd(), "tmp")
            if not os.path.exists(tmp):
                logger.info("creating tmp dir...")
                os.mkdir(tmp)
            self.tmp_dir = tmp
        
        # Artifacts fetched for verification go to a private scratch dir
        # (not the CWD), and TLS certificates are validated.
        self._artifact_work_dir = tempfile.TemporaryDirectory(prefix="apa-artifacts-")
        concrete_artifact_manager = ConcreteArtifactsManager(
            to_bytes(self._artifact_work_dir.name), validate_certs=True)
        self.camanager = concrete_artifact_manager
        self.rules = self.load_policy(self.policy)
        # --force-with-deps: ansible-core >= 2.16 skips collections already present in the configured
        # collection paths, so force every requirement and dependency into the private tmp dir.
        galaxy_args = ['ansible-galaxy', 'collection', 'install', '-r', self.requirements_file,
                   '-p', self.tmp_dir, '--force-with-deps']
        self.gcli = GalaxyCLI(args=galaxy_args)
        # self.gcli.run()

    def install_collection(self):
        logger.info("install collection")
        # galaxy_args = ['ansible-galaxy', 'collection', 'install', '-r', self.requirements_file,
        #            '-p', self.tmp_dir]
        # ToDo:check if empty dir
        dir = os.listdir(self.tmp_dir)
        if len(dir) != 0:
            msg = "clean up tmp dir because tmp dir is not empty: {}".format(self.tmp_dir)
            logger.info(msg)
            shutil.rmtree(self.tmp_dir)
            os.mkdir(self.tmp_dir)
        # install
        self.gcli.run()
        # GalaxyCLI(args=galaxy_args).run()

    def analyze_installed_collection(self):
        analyzed_collections = []
        # get installed collections
        collections = self.list_installed_collection()
        # get download info from dependency map
        depmap_data = self.get_data_from_depenency_map()
        for collection in collections:
            name = collection.name
            namespace = collection.namespace
            version = collection.ver
            local_path = to_text(collection.src)
            repository, dependencies = self.analyze_manifest_file(local_path)
            dinfo = self.get_download_info(namespace, name, version, depmap_data)
            verification = self.verify_collection(namespace, name, version, local_path, dinfo)
            # Galaxy statistics describe one specific Galaxy artifact. Attach
            # them only when the installed bytes are proven to be that
            # artifact; never on the strength of the self-asserted name.
            if verification["galaxy_artifact"]:
                download_count, score, survey_count, deprecated = self.get_state_from_galaxy(
                    verification["galaxy_api"], namespace, name)
            else:
                download_count, score, survey_count, deprecated = "", "", "", None
            # Data to be used for verification
            cdata = {"name": name, 
            "namespace": namespace, 
            "collection_info":{
                "version": version, 
                "local_path": local_path,
                "repository": repository,
                "dependencies": dependencies,
                "sha256_hash": dinfo["sha256_hash"] if dinfo else "",
                "type": dinfo["type"] if dinfo else "",
                "src": dinfo["src"] if dinfo else ""
            },
            "verification": {
                "verified": verification["verified"],
                "method": verification["method"],
                "reason": verification["reason"]
            },
            "state":{
                "download_count": download_count,
                "community_score": score,
                "community_survey_count": survey_count,
                "deprecated": deprecated
            }
            }
            # check dependency
            validate_res = self.validate_collection(self.rules, cdata)
            cdata["valid"] = validate_res
            analyzed_collections.append(cdata)
        return analyzed_collections
    
    def load_policy(self, policy):
        with open(policy) as f:
            rules = yaml.safe_load(f) or {}
        msg = 'policy: {}'.format(rules)
        logger.debug(msg)
        return rules

    def find_policy_pin(self, namespace, name, version):
        """Return the operator-pinned sha256 for namespace.name:version, if any.

        Pins live in the policy file (operator-controlled), never in the
        requirements file (the untrusted input under analysis).
        """
        for pin in self.rules.get("pinned_artifacts") or []:
            if (str(pin.get("namespace")) == namespace and str(pin.get("name")) == name
                    and str(pin.get("version")) == version and pin.get("sha256")):
                return str(pin["sha256"]).strip().lower()
        return None

    def validate_collection(self, rules, collection):
        valid = False
        # fail closed: an artifact whose identity is not bound to its bytes
        # is invalid regardless of the namespace/name in its manifest
        if not collection.get("verification", {}).get("verified"):
            msg = '{}.{}: unverified artifact ({})'.format(
                collection["namespace"], collection["name"],
                collection.get("verification", {}).get("reason"))
            logger.warning(msg)
            return False
        # check allow condition
        for rule in rules.get("allow_condition") or []:
            dc = False
            cs = False
            csc = False
            if "download_count" in rule:
                if type(collection["state"]["download_count"]) is int:
                    if  collection["state"]["download_count"] >= rule["download_count"]:
                        dc = True
            else:
                dc = True
            if "community_score" in rule:
                if type(collection["state"]["community_score"]) is float:
                    if  collection["state"]["community_score"] >= rule["community_score"]:
                        cs = True  
            else:
                cs = True
            if "community_survey_count" in rule:
                if type(collection["state"]["community_survey_count"]) is int:
                    if  collection["state"]["community_survey_count"] >= rule["community_survey_count"]:
                        csc = True  
            else:
                csc = True
            if dc and cs and csc:
                valid = True
        # check whitelist
        if not valid:
            logger.debug("whitelist check...")
            for rule in rules.get("allow_list") or []:
                name_match = False
                ns_match = False
                if "name" in rule:
                    name_match = self.MatchPattern(rule["name"], collection["name"])
                else:
                    name_match = True
                if "namespace" in rule:
                    ns_match = self.MatchPattern(rule["namespace"], collection["namespace"])
                else:
                    ns_match = True
                if name_match and ns_match:
                    valid = True
        return valid

    def MatchPattern(self, pattern, value): 
        pattern = pattern.replace(' ', '')
        if pattern == "":
            return True
        elif pattern == "*":
            return True
        elif "*" in pattern:
            m = re.match(pattern, value)
            return m
        elif pattern == value:
            return True
        # elif  "," in pattern:
        #     patterns = pattern.split(",")
        #     return MatchWithPatternArray(value, patterns)
        else:
            return False
        

    def list_installed_collection(self):
        collections = []
        logger.info("list installed collection")
        collection_path = os.path.join(self.tmp_dir, 'ansible_collections')
        # list all collections
        collection_path = validate_collection_path(collection_path)
        # ansible-core >= 2.16 find_existing_collections only sees collections importable from the
        # configured collection paths, so walk the private install dir ourselves.
        if os.path.isdir(collection_path):
            for namespace in sorted(os.listdir(collection_path)):
                namespace_path = os.path.join(collection_path, namespace)
                if not os.path.isdir(namespace_path):
                    continue
                for name in sorted(os.listdir(namespace_path)):
                    b_path = to_bytes(os.path.join(namespace_path, name))
                    if not os.path.isdir(b_path):
                        continue
                    try:
                        collections.append(Candidate.from_dir_path_as_unknown(b_path, self.camanager))
                    except ValueError as err:
                        logger.warning(to_text(err))
            logger.debug(collections)
        return collections

    def get_data_from_depenency_map(self):
        collection_urls = []
        requirements = self.gcli._require_one_of_collections_requirements(
            "", self.requirements_file,
            artifacts_manager=self.camanager,
        )['collections']
        dep_map = _resolve_depenency_map(set(requirements),
            galaxy_apis=self.gcli.api_servers,
            preferred_candidates=None,
            concrete_artifacts_manager=self.camanager,
            no_deps=context.CLIARGS['no_deps'],
            allow_pre_release=context.CLIARGS['allow_pre_release'],
            upgrade=False,
            include_signatures=False,
            offline=False)
        msg = 'resolve_depenency_map: {}'.format(dep_map)
        logger.debug(msg)
        for _, concrete_coll_pin in dep_map.copy().items():
            msg = '{} : type:{}'.format(to_text(concrete_coll_pin), concrete_coll_pin.type)
            logger.debug(msg)
            ccp = {"name": to_text(concrete_coll_pin), "src": to_text(concrete_coll_pin.src),
                   "ver": concrete_coll_pin.ver, "type": concrete_coll_pin.type,
                   "sha256_hash": "", "expected_sha256": "", "artifact_path": None,
                   "galaxy_api": None, "configured_galaxy": False, "error": ""}
            try:
                if concrete_coll_pin.is_file or concrete_coll_pin.is_url:
                    # hash the artifact bytes themselves
                    b_path = self.camanager.get_artifact_path(concrete_coll_pin)
                    ccp["artifact_path"] = to_text(b_path)
                    ccp["sha256_hash"] = self.sha256_file(b_path)
                elif concrete_coll_pin.type == "galaxy":
                    # ansible-core >= 2.19 caches (CollectionVersionMetadata, GalaxyAPI)
                    metadata, _ = self.camanager._galaxy_collection_cache[concrete_coll_pin]
                    ccp["src"] = metadata.download_url
                    ccp["expected_sha256"] = metadata.artifact_sha256
                    ccp["galaxy_api"] = concrete_coll_pin.src
                    ccp["configured_galaxy"] = self.is_configured_galaxy_server(concrete_coll_pin.src)
                    # download (ansible verifies against the Galaxy-supplied
                    # hash) and hash it again ourselves
                    b_path = self.camanager.get_galaxy_artifact_path(concrete_coll_pin)
                    ccp["artifact_path"] = to_text(b_path)
                    ccp["sha256_hash"] = self.sha256_file(b_path)
                else:
                    # git / dir / subdirs: no single artifact to hash
                    ccp["error"] = "source type '{}' cannot be bound to an artifact hash".format(concrete_coll_pin.type)
            except (AnsibleError, RuntimeError, OSError) as err:
                ccp["error"] = "failed to obtain artifact: {}".format(to_text(err))
            logger.debug(ccp)
            collection_urls.append(ccp)
        return collection_urls

    def get_download_info(self, namespace, name, version, download_info):
        di_key = '{}.{}:{}'.format(namespace,name,version)
        dinfo = [di for di in download_info if di['name'] == di_key]
        if not dinfo:
            return None
        return dinfo[0]

    @staticmethod
    def sha256_file(path):
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(65536), b''):
                h.update(chunk)
        return h.hexdigest()

    @staticmethod
    def _read_tar_member(tar_path, member_name):
        with tarfile.open(to_text(tar_path), mode='r') as tf:
            member = tf.getmember(member_name)
            if not member.isfile():
                raise ValueError('{} is not a regular file in the artifact'.format(member_name))
            fobj = tf.extractfile(member)
            return fobj.read()

    def installed_tree_matches_artifact(self, local_path, artifact_path):
        """True if the installed tree came from exactly this artifact.

        ansible-galaxy installs MANIFEST.json and FILES.json verbatim and
        checks every installed file against FILES.json, whose hash is in
        MANIFEST.json. Equal MANIFEST.json + FILES.json therefore bind the
        installed content to the hashed artifact (and close the gap between
        the installer's fetch and ours).
        """
        for member in ('MANIFEST.json', 'FILES.json'):
            installed = os.path.join(local_path, member)
            if not os.path.isfile(installed):
                return False
            with open(installed, 'rb') as f:
                installed_bytes = f.read()
            if installed_bytes != self._read_tar_member(artifact_path, member):
                return False
        return True

    def is_configured_galaxy_server(self, api):
        """True if api is one of the Galaxy servers configured for ansible-galaxy.

        A requirements file may name any URL as a collection's `source`, and
        ansible-galaxy then downloads from an ad-hoc server for that URL. Such
        a server is chosen by the untrusted input under analysis, so the
        hashes and statistics it publishes prove nothing.
        """
        return any(api is server for server in self.gcli.api_servers)

    def galaxy_artifact_sha256(self, namespace, name, version):
        """(sha256, GalaxyAPI) a configured Galaxy server publishes for namespace.name:version, or (None, None)."""
        for api in self.gcli.api_servers:
            try:
                meta = api.get_collection_version_metadata(namespace, name, version)
            except (GalaxyError, AnsibleError) as err:
                logger.debug('galaxy metadata lookup failed on {}: {}'.format(api.api_server, err))
                continue
            if meta and meta.artifact_sha256:
                return str(meta.artifact_sha256).lower(), api
        return None, None

    def verify_collection(self, namespace, name, version, local_path, dinfo):
        """Bind the self-asserted identity to the bytes that were installed."""
        res = {"verified": False, "method": None, "reason": "", "galaxy_artifact": False, "galaxy_api": None}
        if dinfo is None:
            res["reason"] = "installed collection does not correspond to any resolved requirement"
            return res
        if dinfo.get("error"):
            res["reason"] = dinfo["error"]
            return res
        actual = (dinfo.get("sha256_hash") or "").lower()
        if not actual or not dinfo.get("artifact_path"):
            res["reason"] = "artifact hash could not be computed"
            return res
        try:
            if not self.installed_tree_matches_artifact(local_path, dinfo["artifact_path"]):
                res["reason"] = "installed tree does not match the hashed artifact"
                return res
        except (KeyError, ValueError, OSError, tarfile.TarError) as err:
            res["reason"] = "cannot compare installed tree with artifact: {}".format(err)
            return res

        if dinfo["type"] == "galaxy" and dinfo.get("configured_galaxy"):
            expected = (dinfo.get("expected_sha256") or "").lower()
            if expected and expected == actual:
                res.update(verified=True, method="galaxy", galaxy_artifact=True,
                           galaxy_api=dinfo.get("galaxy_api"),
                           reason="artifact sha256 matches Galaxy-published hash")
            else:
                res["reason"] = "artifact sha256 does not match Galaxy-published hash"
            return res

        # file / url, or galaxy from a server that only the requirements file
        # names: the manifest identity (and that server's hash) is only a
        # claim. Accept it if a configured Galaxy server publishes exactly
        # these bytes under that identity, or if the operator pinned these
        # bytes in the policy.
        galaxy_hash, galaxy_api = self.galaxy_artifact_sha256(namespace, name, version)
        if galaxy_hash and galaxy_hash == actual:
            res.update(verified=True, method="galaxy_artifact_match", galaxy_artifact=True,
                       galaxy_api=galaxy_api,
                       reason="local artifact is byte-identical to the Galaxy artifact")
            return res
        pinned = self.find_policy_pin(namespace, name, version)
        if pinned and pinned == actual:
            res.update(verified=True, method="policy_pin",
                       reason="artifact sha256 matches policy pinned_artifacts entry")
            return res
        if pinned:
            res["reason"] = "artifact sha256 does not match policy pin"
        elif galaxy_hash:
            res["reason"] = "artifact differs from the Galaxy artifact it claims to be"
        else:
            res["reason"] = "no Galaxy artifact or policy pin to bind the artifact to"
        if dinfo["type"] == "galaxy":
            res["reason"] += " (downloaded from a Galaxy server that is not configured: {})".format(
                to_text(getattr(dinfo.get("galaxy_api"), "api_server", dinfo.get("galaxy_api"))))
        return res

    def analyze_manifest_file(self, local_path):
        repository = ""
        dependencies = ""
        manifest_path = os.path.join(local_path, 'MANIFEST.json')
        if os.path.exists(manifest_path):
            with open(manifest_path) as f:
                info = json.load(f)
                repository = info["collection_info"]["repository"]
                dependencies = info["collection_info"]["dependencies"]
        return repository, dependencies
    
    def get_state_from_galaxy(self, api, namespace, name):
        """Collection statistics from the Galaxy server that vouched for the artifact.

        Uses the v3 collection endpoint (Galaxy NG); the legacy
        /api/internal/ui/search/ API no longer exists. Galaxy NG has no
        community score or surveys, so those are always reported empty and
        rules on them cannot be satisfied (fail closed).
        """
        download_count = ""
        community_score = ""
        community_survey_count = ""
        deprecated = None
        if api is None:
            return download_count, community_score, community_survey_count, deprecated
        try:
            api_path = api.available_api_versions['v3']
            url = _urljoin(api.api_server, api_path, 'collections', namespace, name, '/')
            msg = 'api url: {}'.format(url)
            logger.debug(msg)
            data = api._call_galaxy(url, error_context_msg='Error when getting collection stats for {}.{} from {}'.format(
                namespace, name, api.api_server))
        except (GalaxyError, AnsibleError, KeyError) as err:
            logger.warning('failed to get stats for {}.{}: {}'.format(namespace, name, err))
            return download_count, community_score, community_survey_count, deprecated
        if data.get("namespace") != namespace or data.get("name") != name:
            logger.warning('galaxy returned a different collection: {}.{}'.format(data.get("namespace"), data.get("name")))
            return download_count, community_score, community_survey_count, deprecated
        if type(data.get("download_count")) is int:
            download_count = data["download_count"]
        deprecated = bool(data.get("deprecated", False))
        msg = 'matched collection info: download_count:{}, deprecated:{}'.format(download_count, deprecated)
        logger.debug(msg)
        return download_count, community_score, community_survey_count, deprecated

    def make_final_dicision(self, collections):
        valid_dependencies = True
        invalids = []
        for collection in collections:
            if not collection["valid"]:
                valid_dependencies = False
                invalids.append('{}:{}'.format(collection["namespace"], collection["name"]))
        if valid_dependencies:
            final_msg = "All dependent collections are valid!"
        else:
            final_msg = "Contains invalid collections: {}".format(",".join(invalids)) 
        return valid_dependencies, final_msg

def main():
    parser = argparse.ArgumentParser(
        prog='analyzer.py',
        description='Ansible Collection Analyzer',
        epilog='end',
        add_help=True,
    )
    parser.add_argument('-r', '--requirements_file', help='requirements file')
    parser.add_argument('-d', '--download_path', help='tmp dir to download the collections to.')
    parser.add_argument('-o', '--output_file', help='file to export result.')
    parser.add_argument('-p', '--policy', help='allow policy.')
    
    args = parser.parse_args()
    requirements_file = args.requirements_file
    output_file = args.output_file
    tmp_dir = args.download_path
    policy = args.policy
    cda = CollectionDependencyAnalyzer(requirements_file, tmp_dir, policy)
    cda.install_collection()
    clist = cda.analyze_installed_collection()
    final_dicision, msg = cda.make_final_dicision(clist)
    res = {"collections": clist, "roles": []}
    with open(output_file, 'w') as f:
        json.dump(res, f, ensure_ascii=False, indent=4)
    print("dependency check: ", final_dicision)
    print(msg)
    return final_dicision, msg

if __name__ == '__main__':
    main()