* [v0.8.11](#v0811)
    * [Downloads](#downloads-for-v0811)
        * [Source Code](#source-code-for-v0811)
        * [Distro Packages](#distro-packages-for-v0811)
    * [General Release Notes](#general-release-notes-for-v0811)
    * [Urgent Upgrade Notes](#urgent-upgrade-notes-for-v0811)
    * [Changes by Component](#changes-by-component-in-v0811)
        * [Changes to _cmt_](#changes-to-cmt-in-v0811)
        * [Changes to _cmtadm_](#changes-to-cmtadm-in-v0811)
        * [Changes to _cmtinv_](#changes-to-cmtinv-in-v0811)
        * [Changes to _cmu_](#changes-to-cmu-in-v0811)
        * [Changes to other files](#changes-to-other-files-in-v0811)
    * [Known Regressions](#known-regressions-in-v0811)
    * [Dependencies](#dependencies-for-v0811)
    * [Test Results](#test-results-for-v0811)
        * [Bandit](#bandit-results-for-v0811)
        * [Coverage](#coverage-results-for-v0811)
        * [Flake8](#flake8-results-for-v0811)
        * [Mypy](#mypy-results-for-v0811)
        * [Pylint](#pylint-results-for-v0811)
        * [Regexploit](#regexploit-results-for-v0811)
        * [Ruff](#ruff-results-for-v0811)
        * [Semgrep](#semgrep-results-for-v0811)
        * [validate_playbooks](#validate_playbooks-results-for-v0811)
        * [validate_yaml](#validate_yaml-results-for-v0811)
        * [YAMLlint](#yamllint-results-for-v0811)

# v0.8.11

## Downloads for v0.8.11

### Source Code for v0.8.11

Source code tarballs are created by GitHub. The source code is also
available by checking out the git repository.

### Distro packages for v0.8.11

CMT v0.8.11 does not include distro packages. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with distro packages.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) (Debian 12+ all / Ubuntu 24.04+ all / Raspberry Pi OS arm64) | `fixme` |
| [fixme](https://fixme) (RHEL 8+ amd64) | `fixme` |
| [fixme](https://fixme) (SLES/openSUSE 15.6+ amd64) | `fixme` |
-->

## General Release Notes for v0.8.11

This is a tagged release of __Cluster Management Toolkit for Kubernetes__ (CMT).
It provides support for setting up Kubernetes clusters either using templates (recommended)
or step by step.

It also provides tools for managing the underlying hosts (and, optionally, hosts
that are not part of the cluster) using Ansible.

Finally it contains a Curses-based user interface (_cmu_) that provides an overview
of the cluster objects and their relations; for instance the user interface provides
links from the Pod view directly to its controller, config maps, logs, namespace,
secrets, etc.

## Urgent Upgrade Notes for v0.8.11

* Upstream `orjson` has unpatched critical security vulnerabilities.
  While all JSON data that is serialised by CMT is considered trusted
  (data from the control plane), it has been decided that since upstream
  does not seem to be concerned about security issues in the `orjson` code-base
  it is better to migrate away from its use before we end up relying on it
  in ways that might exposure CMT to security issues.

## Deprecations in v0.8.11

* The `telemetry.intel.com` Kubernetes API was deprecated by Intel in 2025;
  since it had no wider community uptake, and is unmaintained upstream,
  support for it has been removed.
* The `kiosk.sh` Kubernetes API was deprecated in CMT v0.8.8, and will be removed in _v0.9.0_.
* _cmtadm_ `ClusterDeployment` template API-versions v1alpha1 through v1alpha4 were
  deprecated in CMT v0.8.11 and will be removed in _v0.9.0_.
* _cmtadm_ `ClusterDeployment` template API-version v1alpha5 was
  deprecated in CMT v0.8.11 and will be removed in _v0.9.2_.
* The _cmtadm_ `prepare` and `setup-control-plane` commands were
  deprecated in CMT v0.8.11 and will be removed in _v1.0.0_.
* Non-templated installation is deprecated in CMT v0.8.11 and will be removed
  in _v1.0.0_.

## Changes by Component in v0.8.11

### Changes to _cmt_ in v0.8.11

N/A

### Changes to _cmtadm_ in v0.8.11

* Add support for expansion of `~/` to `cmtadm create-cluster`.
* The sudo-path used by new versions of Ubuntu is now supported.
* When using the v1alpha6 template for creating clusters _cmtadm_ can now
  set Ansible variables for the control planes, groups, and hosts.
* When using the v1alpha6 template for creating clusters _cmtadm_ can now
  add public ssh-keys that are not taken from .ssh.
* The template-file can now optionally be specified using configlet-directory
  instead of a monolithic configuration file.
* The code for replacing localhost with the IP-address of the API-server
  has been adjusted; previously it would only work when run locally;
  now it will hopefully also work remotely, as long as the IP-address
  used for installation is the same as the address used by the API-server.
* Add sanity checks during cluster creation; check that kubectl exists,
  and optionally also git + helm (if they're used during workload deployment).
  Ideally more sanity checks will be added later on.

### Changes to _cmtinv_ in v0.8.11

N/A

### Changes to _cmu_ in v0.8.11

* Simplify remnants handling now that all parser-rules return remnants
  in a unified manner. For the time being we'll keep some code in _cmu_
  that exits if one of the parser-rules returns invalid remnants,
  but that will be removed if sufficient testing can be done before
  the v0.8.11 release.
* Fix reversed sorting for listpads in info-view.
* Fix alternate paths for labels and annotations for the info view.
* You can now select and open a node from the control plane list
  in `Cluster Overview`.
* It's now possible to show the API-server status using UTF-8 symbols.

### Changes to other files in v0.8.11

* All logparsers have been restructed to return
  the same parameters in the same order (where applicable).
* All logparsers have had their type signatures
  corrected and verified; from now on `logparser.py` will
  no longer get release exceptions for type warnings.
* All remnants returned form `logparser.py` now behave in the same manner.
* All modules have been refactored.
* diffstat: 1070 files changed, 69388 insertions(+), 41138 deletions(-)

### Notable view-file changes (changed API-files)

* deckhouse.io (10 changed files)
* aquasecurity.github.io.yaml (9 changed files)
* aquasecurity.github.io (8 changed files)
* kubeflow.org.yaml (7 changed files)
* config.openshift.io (6 changed files)
* cilium.io (6 changed files)
* apps.kruise.io (6 changed files)
* observability.deckhouse.io (6 changed files)
* k8s.ovn.org (6 changed files)
* neuvector.com (6 changed files)
* yaml (6 changed files)
* operator.tekton.dev.yaml (6 changed files)
* cluster.x-k8s.io (5 changed files)
* mlops.seldon.io (5 changed files)
* apps.kruise.io.yaml (5 changed files)
* kubevirt.io.yaml (5 changed files)

### Notable view-file changes (changed line count)

* views/DestinationRule.networking.istio.io.yaml (251 changed lines)
* views/PodGroup.scheduling.k8s.io.yaml (155 changed lines)
* views/variables/event_reasons.var (120 changed lines)
* views/templates/VirtualMachine.kubevirt.io.yaml.j2 (82 changed lines)
* views/Module.deckhouse.io.yaml (74 changed lines)
* views/MutatingAdmissionPolicyBinding.admissionregistration.k8s.io.yaml (68 changed lines)
* views/ValidatingAdmissionPolicyBinding.admissionregistration.k8s.io.yaml (68 changed lines)
* views/ClusterNetworkPolicy.policy.networking.k8s.io.yaml (67 changed lines)
* views/KubeadmConfigTemplate.bootstrap.cluster.x-k8s.io.yaml (58 changed lines)
* views/__ClusterInfraAssessmentReportData.aquasecurity.github.io.yaml (51 changed lines)
* views/__ClusterRbacAssessmentReportData.aquasecurity.github.io.yaml (51 changed lines)
* views/__InfraAssessmentReportData.aquasecurity.github.io.yaml (51 changed lines)
* views/__RbacAssessmentReportData.aquasecurity.github.io.yaml (51 changed lines)
* views/MachineDrainRule.cluster.x-k8s.io.yaml (50 changed lines)
* views/templates/KubeVirt.kubevirt.io.yaml.j2 (50 changed lines)

### parser-file changes

12 parserfiles were added.

## Known Regressions in v0.8.11

No known regressions, but the large amount of refactoring may have introduced issues.

## Known Issues in v0.8.11

* The Markdown formatter doesn't handle brackets in mentions, such as `@dependabot[bot]`;
  this is an upstream issue in Pygments and has been reported as
  [Pygments Issue #3252](https://github.com/pygments/pygments/issues/3252).
* Due to the way `cmu` works the file-viewer needs a backing listview,
  so `Debug Logs` was picked for the purpose (since it's always available
  even when the cluster is unavailable (or `--disable-kubernetes` is used).
* Nested lists and lists with checkboxes in Markdown have some formatting issues.
* When changing views or reloading data the screen still looks a bit buggy;
  this is a long-standing issue, and is purely cosmetic.
* Updating the version cache is very slow, since it serialises the requests;
  this is by design, to avoid getting rate-limited by GitHub, but when
  having a token for GitHub in .netrc it would probably make sense to use parallel
  requests instead.

## Dependencies for v0.8.11

### Python

> [!NOTE]
> In most/all cases there are suitable distro packages for these dependencies in SUSE,
> but the package have the Python-version included in their names, so `cmt-install.py`
> currently does not handle these dependencies properly. Once we switch to providing
> proper distro packages instead this problem should go away.

| PIP Name       | Minimum Version | Note                                    |
| :------------- | :-------------- | :-------------------------------------- |
| ansible-runner | 2.1.4           | openSUSE/SLES/RHEL, unsupported distros |
| cryptography   |                 | openSUSE, unsupported distros           |
| jinja2         | 3.1.6           | openSUSE/SLES/RHEL, unsupported distros |
| natsort        | 8.0.2           | openSUSE/SLES/RHEL, unsupported distros |
| paramiko       |                 | openSUSE/SLES/RHEL, unsupported distros |
| pygments       | 2.20.0          | OpenSUSE/SLES/RHEL, unsupported distros |
| PyYAML         | 6.0             | Unsupported distros                     |
| ruamel.yaml    | 0.17.21         | Unsupported distros [1]                 |
| ruyaml         | 0.91.0          | Unsupported distros [1]                 |
| setuptools     | 84.1.0          | openSUSE/SLES/RHEL, unsupported distros |
| ujson          | 6.0.0           | openSUSE/SLES/RHEL, unsupported distros |
| urllib3        | 2.8.0           | openSUSE/SLES, unsupported distros      |
| validators     | 0.28.3          | openSUSE/SLES/RHEL, unsupported distros |

**[1]**: Only one of `ruamel.yaml` and `ruyaml` is necessary.

### Distro Packages

| Package Name                  | Distro             |
| :---------------------------- | :----------------- |
| ansible                       | Debian/Ubuntu/SUSE |
| python3-ansible-runner        | Debian/Ubuntu      |
| python3-cryptography          | Debian/RHEL/Ubuntu |
| python3-jinja2                | Debian/Ubuntu      |
| python3-natsort               | Debian/Ubuntu      |
| python3-paramiko              | Debian/Ubuntu      |
| python3-pip                   | Debian/Ubuntu      |
| python3-pygments              | Debian/Ubuntu      |
| python3-pyyaml                | RHEL               |
| python3-ruyaml                | Debian/Ubuntu [2]  |
| python3-ruamel.yaml           | Debian/Ubuntu [2]  |
| python3-ruamel-yaml           | RHEL/SUSE          |
| python3-ujson                 | Debian/Ubuntu      |
| python3-urllib3               | Debian/Ubuntu/RHEL |
| python3-validators            | Debian/Ubuntu      |
| python3-yaml                  | Debian/Ubuntu      |
| sshpass                       | All                |

**[2]**: Only one of `ruamel.yaml` and `ruyaml` is necessary.

### Manual Installation or Unknown Distro Packages

| Software | Distro              |
| :------- | :------------------ |
| ansible  | Unsupported distros |
| sshpass  | Unsupported distros |

## Test Results for v0.8.11

Before release the code quality has been checked with _pylint_, _flake8_, _mypy_, and _ruff_.
The code has been checked for security issues using _bandit_, _regexploit_, and _semgrep_.
The _Ansible_ playbooks have been checked using _ansible-lint_.
YAML-files have been checked using _yamllint_ and validated against predefined schemas.
JSON-files have been checked using _jsonlint-php_.
Unit-test coverage has been measured using _python3-coverage_.
Additionally the repository is checked by _snyk_, _codeql_, and _dependabot_.

The results of these tests are as follows:

### Bandit Results for v0.8.11

Commandline: `bandit -c .bandit`.
Execute with `make bandit`.

Version: 1.9.4

Output:

```
Run started:2026-12-23 21:18:46.750558+00:00

Test results:
	No issues identified.

Code scanned:
	Total lines of code: 67845
	Total lines skipped (#nosec): 4

Run metrics:
	Total issues (by severity):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
	Total issues (by confidence):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
Files skipped (0):

Run started:2026-12-23 21:18:49.588794+00:00

Test results:
	No issues identified.

Code scanned:
	Total lines of code: 49701
	Total lines skipped (#nosec): 4

Run metrics:
	Total issues (by severity):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
	Total issues (by confidence):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
Files skipped (0):
```

### Coverage Results for v0.8.11

Commandline: `python3-coverage run --branch --append <file> && python3-coverage report --sort cover --precision 1`.

Execute with:

```
make coverage-clean
make coverage-all
make coverage-markdown
```

Version: 7.16.1

Output:

| File                                                                                       | Statements |  Missing | Branches | Partial |  Coverage |
| :----------------------------------------------------------------------------------------- | ---------: | -------: | -------: | ------: | --------: |
| clustermanagementtoolkit/listgetters/get\_pod\_resource\_list.py                           |        436 |      415 |      226 |       0 |      3.2% |
| clustermanagementtoolkit/curses\_helper/uiprops.py                                         |       1822 |     1691 |      894 |       0 |      4.8% |
| clustermanagementtoolkit/infogetters/get\_obj.py                                           |        284 |      259 |      178 |       0 |      5.4% |
| clustermanagementtoolkit/infogetters/get\_obj\_lookup.py                                   |         80 |       73 |       48 |       0 |      5.5% |
| clustermanagementtoolkit/datagetters/datagetter\_latest\_version.py                        |         75 |       69 |       30 |       0 |      5.7% |
| clustermanagementtoolkit/logparser/split\_json\_style.py                                   |        175 |      156 |      114 |       0 |      6.6% |
| clustermanagementtoolkit/checks/get\_pod\_set.py                                           |         26 |       23 |       18 |       0 |      6.8% |
| clustermanagementtoolkit/infogetters/get\_sas\_info.py                                     |         60 |       54 |       22 |       0 |      7.3% |
| clustermanagementtoolkit/listgetters\_async/postprocessor\_node\_resources.py              |         54 |       48 |       28 |       0 |      7.3% |
| clustermanagementtoolkit/checks/check\_running\_pods.py                                    |         90 |       80 |       46 |       0 |      7.4% |
| clustermanagementtoolkit/infogetters/get\_obj\_ranges.py                                   |         39 |       34 |       24 |       0 |      7.9% |
| clustermanagementtoolkit/formatters/format\_ansible.py                                     |         53 |       46 |       32 |       0 |      8.2% |
| clustermanagementtoolkit/listgetters/get\_pod\_containers\_list.py                         |         46 |       40 |       24 |       0 |      8.6% |
| clustermanagementtoolkit/infogetters/get\_eps\_subsets\_info.py                            |         33 |       28 |       20 |       0 |      9.4% |
| clustermanagementtoolkit/logparser/expand\_event\_objectmeta.py                            |         69 |       59 |       36 |       0 |      9.5% |
| clustermanagementtoolkit/checks/check\_file\_permissions.py                                |        123 |      107 |       42 |       0 |      9.7% |
| clustermanagementtoolkit/listgetters/listgetter\_files.py                                  |         88 |       75 |       46 |       0 |      9.7% |
| clustermanagementtoolkit/networkio/update\_version\_cache.py                               |        159 |      133 |       76 |       0 |     11.1% |
| clustermanagementtoolkit/logparser/fold\_message\_with\_remnants.py                        |         48 |       40 |       24 |       0 |     11.1% |
| clustermanagementtoolkit/logparser/initialise\_logparser.py                                |         58 |       48 |       32 |       0 |     11.1% |
| clustermanagementtoolkit/infogetters/get\_container\_info.py                               |         44 |       37 |       18 |       0 |     11.3% |
| clustermanagementtoolkit/checks/check\_kubelet\_and\_kube\_proxy\_versions.py              |         68 |       58 |       20 |       0 |     11.4% |
| clustermanagementtoolkit/logparser/expand\_event.py                                        |         77 |       64 |       36 |       0 |     11.5% |
| clustermanagementtoolkit/listgetters/get\_info\_by\_last\_applied\_configuration.py        |         41 |       34 |       18 |       0 |     11.9% |
| clustermanagementtoolkit/listgetters/listgetter\_dir.py                                    |         56 |       46 |       28 |       0 |     11.9% |
| clustermanagementtoolkit/networkio/download\_files.py                                      |        129 |      107 |       52 |       0 |     12.2% |
| clustermanagementtoolkit/cluster\_actions/get\_crio\_version.py                            |         12 |       10 |        4 |       0 |     12.5% |
| clustermanagementtoolkit/infogetters/get\_journalctl\_log.py                               |         74 |       61 |       30 |       0 |     12.5% |
| clustermanagementtoolkit/infogetters/get\_obj\_tuple.py                                    |         37 |       30 |       18 |       0 |     12.7% |
| clustermanagementtoolkit/formatters/format\_caddyfile.py                                   |        101 |       83 |       44 |       1 |     13.1% |
| clustermanagementtoolkit/generators/fieldgenerator.py                                      |         51 |       41 |       24 |       0 |     13.3% |
| clustermanagementtoolkit/infogetters/get\_obj\_status\_tuple.py                            |         27 |       22 |       10 |       0 |     13.5% |
| clustermanagementtoolkit/kubernetes\_helper/get\_cluster\_name.py                          |         16 |       13 |        6 |       0 |     13.6% |
| clustermanagementtoolkit/infogetters/logpad\_formatted.py                                  |         35 |       28 |       16 |       0 |     13.7% |
| clustermanagementtoolkit/infogetters/generic\_infogetter.py                                |         31 |       25 |       12 |       0 |     14.0% |
| clustermanagementtoolkit/infogetters/get\_cmt\_log.py                                      |         86 |       69 |       30 |       0 |     14.7% |
| clustermanagementtoolkit/infogetters/\_\_get\_container\_info.py                           |         24 |       19 |       10 |       0 |     14.7% |
| clustermanagementtoolkit/kubernetes\_helper/kubernetesresourcecache.py                     |         76 |       59 |       46 |       1 |     14.8% |
| clustermanagementtoolkit/cmtlib/check\_versions\_yum.py                                    |         39 |       30 |       20 |       0 |     15.3% |
| clustermanagementtoolkit/cluster\_actions/get\_api\_server\_package\_version.py            |         60 |       47 |       24 |       0 |     15.5% |
| clustermanagementtoolkit/generators/generator\_list\_with\_status.py                       |         36 |       27 |       22 |       0 |     15.5% |
| clustermanagementtoolkit/listgetters\_async/get\_context\_list.py                          |         28 |       22 |       10 |       0 |     15.8% |
| clustermanagementtoolkit/curses\_helper/confirmationbox.py                                 |         53 |       43 |       10 |       0 |     15.9% |
| clustermanagementtoolkit/kubernetes\_helper/get\_controller\_from\_owner\_references.py    |         17 |       13 |        8 |       0 |     16.0% |
| clustermanagementtoolkit/listgetters/listgetter\_namespaced\_resources.py                  |         36 |       28 |       14 |       0 |     16.0% |
| clustermanagementtoolkit/listgetters/get\_pv\_from\_pvc\_name.py                           |         21 |       16 |       10 |       0 |     16.1% |
| clustermanagementtoolkit/checks/check\_control\_plane.py                                   |         68 |       54 |       18 |       0 |     16.3% |
| clustermanagementtoolkit/ansible\_helper/ansible\_write\_log.py                            |         78 |       61 |       38 |       2 |     16.4% |
| clustermanagementtoolkit/logparser/parsing\_multiplexer.py                                 |        125 |       91 |       76 |       0 |     16.9% |
| clustermanagementtoolkit/infogetters/get\_task\_log.py                                     |         35 |       26 |       18 |       0 |     17.0% |
| clustermanagementtoolkit/kubernetes\_helper/list\_contexts.py                              |         21 |       16 |        8 |       0 |     17.2% |
| clustermanagementtoolkit/curses\_helper/alert.py                                           |         31 |       23 |       12 |       0 |     18.6% |
| clustermanagementtoolkit/curses\_helper/notice.py                                          |         31 |       23 |       12 |       0 |     18.6% |
| clustermanagementtoolkit/infogetters/logpad\_files.py                                      |         35 |       25 |       18 |       0 |     18.9% |
| clustermanagementtoolkit/kubernetes\_helper/get\_containers.py                             |         20 |       15 |        6 |       0 |     19.2% |
| clustermanagementtoolkit/cmtlib/check\_versions\_zypper.py                                 |         31 |       22 |       14 |       0 |     20.0% |
| clustermanagementtoolkit/kubernetes\_helper/set\_context.py                                |         22 |       15 |       12 |       0 |     20.6% |
| clustermanagementtoolkit/curses\_helper/inputbox.py                                        |         49 |       38 |        4 |       0 |     20.8% |
| clustermanagementtoolkit/logparser/json\_event.py                                          |         68 |       50 |       18 |       0 |     20.9% |
| clustermanagementtoolkit/generators/generator\_timestamp\_with\_age.py                     |         41 |       29 |       16 |       0 |     21.1% |
| clustermanagementtoolkit/logparser/split\_json\_style\_raw.py                              |         39 |       29 |        6 |       0 |     22.2% |
| clustermanagementtoolkit/curses\_helper/progressbar.py                                     |         52 |       37 |       14 |       0 |     22.7% |
| clustermanagementtoolkit/cluster\_actions/run\_playbooks.py                                |         44 |       30 |       16 |       0 |     23.3% |
| clustermanagementtoolkit/infogetters/get\_traceflow.py                                     |         37 |       26 |       10 |       0 |     23.4% |
| clustermanagementtoolkit/kubernetes\_helper/kuberneteshelper.py                            |       1317 |      951 |      624 |      67 |     23.6% |
| clustermanagementtoolkit/curses\_helper/inputwrapper.py                                    |          6 |        4 |        2 |       0 |     25.0% |
| clustermanagementtoolkit/generators/generator\_age\_raw.py                                 |         20 |       13 |        8 |       0 |     25.0% |
| clustermanagementtoolkit/kubernetes\_helper/get\_pod\_restarts\_total.py                   |         20 |       13 |        8 |       0 |     25.0% |
| clustermanagementtoolkit/networkio/scan\_and\_add\_ssh\_keys.py                            |         42 |       30 |        6 |       0 |     25.0% |
| clustermanagementtoolkit/kubernetes\_helper/\_\_read\_kubeconfig.py                        |         40 |       28 |        4 |       0 |     27.3% |
| clustermanagementtoolkit/curses\_helper/\_\_notification.py                                |         18 |       13 |        0 |       0 |     27.8% |
| clustermanagementtoolkit/cluster\_actions/prepare\_vm\_template.py                         |         40 |       27 |        6 |       0 |     28.3% |
| clustermanagementtoolkit/infogetters/get\_log\_info.py                                     |         40 |       27 |        6 |       0 |     28.3% |
| clustermanagementtoolkit/generators/generator\_mem.py                                      |         30 |       19 |        8 |       0 |     28.9% |
| clustermanagementtoolkit/logparser/logparser.py                                            |         51 |       33 |       10 |       0 |     29.5% |
| clustermanagementtoolkit/logparser/reformat\_message\_remnants.py                          |         16 |       10 |        4 |       0 |     30.0% |
| clustermanagementtoolkit/cmtlib/get\_latest\_upstream\_version.py                          |         14 |        9 |        2 |       0 |     31.2% |
| clustermanagementtoolkit/cmtlib/identify\_arch.py                                          |         35 |       22 |        6 |       0 |     31.7% |
| clustermanagementtoolkit/cluster\_actions/join\_nodes.py                                   |         41 |       25 |        8 |       0 |     32.7% |
| clustermanagementtoolkit/ansible\_helper/ansible\_delete\_log.py                           |         15 |        8 |        6 |       0 |     33.3% |
| clustermanagementtoolkit/cluster\_actions/setup\_nodes.py                                  |         28 |       17 |        4 |       0 |     34.4% |
| clustermanagementtoolkit/logparser/custom\_line.py                                         |         43 |       25 |        8 |       0 |     35.3% |
| clustermanagementtoolkit/logparser/strip\_timestamp\_and\_match\_block\_end.py             |         15 |        8 |        4 |       0 |     36.8% |
| clustermanagementtoolkit/kubernetes\_helper/guess\_kind\_with\_version.py                  |         11 |        6 |        0 |       0 |     45.5% |
| clustermanagementtoolkit/cmtio/setup\_paths.py                                             |         49 |       18 |       18 |       0 |     46.3% |
| clustermanagementtoolkit/cluster\_actions/create\_vm\_hosts.py                             |         19 |       10 |        0 |       0 |     47.4% |
| clustermanagementtoolkit/curses\_helper/tag\_item.py                                       |          6 |        2 |        2 |       0 |     50.0% |
| clustermanagementtoolkit/curses\_helper/untag\_item.py                                     |          6 |        2 |        2 |       0 |     50.0% |
| clustermanagementtoolkit/listgetters\_async/get\_inventory\_list.py                        |          2 |        1 |        0 |       0 |     50.0% |
| clustermanagementtoolkit/ansible\_helper/ansible\_run\_playbook.py                         |        118 |       52 |       66 |       6 |     51.1% |
| clustermanagementtoolkit/infogetters/get\_obj\_key\_value.py                               |         73 |       29 |       50 |       8 |     52.0% |
| clustermanagementtoolkit/generators/generator\_address.py                                  |         15 |        6 |        2 |       0 |     52.9% |
| clustermanagementtoolkit/generators/generator\_address\_with\_port.py                      |         15 |        6 |        2 |       0 |     52.9% |
| clustermanagementtoolkit/generators/generator\_uri.py                                      |         15 |        6 |        2 |       0 |     52.9% |
| clustermanagementtoolkit/infogetters/get\_pod\_info.py                                     |         62 |       27 |       18 |       6 |     53.8% |
| clustermanagementtoolkit/logparser/key\_value.py                                           |        156 |       57 |      112 |      26 |     54.9% |
| clustermanagementtoolkit/generators/generator\_selector.py                                 |         14 |        5 |        2 |       0 |     56.2% |
| clustermanagementtoolkit/generators/generator\_toleration.py                               |         14 |        5 |        2 |       0 |     56.2% |
| clustermanagementtoolkit/generators/format\_map\_value.py                                  |         14 |        6 |        0 |       0 |     57.1% |
| clustermanagementtoolkit/generators/generator\_status.py                                   |         14 |        6 |        0 |       0 |     57.1% |
| clustermanagementtoolkit/cmttypes/deeper\_get.py                                           |         31 |       12 |       12 |       4 |     58.1% |
| clustermanagementtoolkit/curses\_helper/themeattr\_to\_curses.py                           |         55 |       20 |       26 |       7 |     59.3% |
| clustermanagementtoolkit/cluster\_actions/prepare\_nodes.py                                |         20 |        8 |        0 |       0 |     60.0% |
| clustermanagementtoolkit/listgetters/generic\_listgetter.py                                |         21 |        6 |        8 |       1 |     62.1% |
| clustermanagementtoolkit/curses\_helper/read\_theme.py                                     |         40 |       13 |       12 |       2 |     63.5% |
| clustermanagementtoolkit/infogetters/get\_obj\_items.py                                    |        113 |       37 |       78 |      12 |     63.9% |
| clustermanagementtoolkit/listgetters/filter\_list\_entry.py                                |         93 |       28 |       66 |      12 |     66.0% |
| clustermanagementtoolkit/curses\_helper/clear\_tagged\_items.py                            |          3 |        1 |        0 |       0 |     66.7% |
| clustermanagementtoolkit/curses\_helper/get\_tagged\_items.py                              |          3 |        1 |        0 |       0 |     66.7% |
| clustermanagementtoolkit/generators/generator\_age.py                                      |         12 |        4 |        0 |       0 |     66.7% |
| clustermanagementtoolkit/kubernetes\_helper/resource\_kind\_to\_rtype.py                   |          3 |        1 |        0 |       0 |     66.7% |
| clustermanagementtoolkit/logparser/format\_key\_value.py                                   |         26 |        6 |       10 |       2 |     66.7% |
| clustermanagementtoolkit/logparser/merge\_message.py                                       |         21 |        5 |        6 |       2 |     66.7% |
| clustermanagementtoolkit/curses\_helper/init\_curses.py                                    |        111 |       33 |       32 |       0 |     69.9% |
| clustermanagementtoolkit/cmtio\_yaml/json\_dumps.py                                        |         18 |        5 |        2 |       1 |     70.0% |
| clustermanagementtoolkit/kubernetes\_helper/poolmanagercontext.py                          |         39 |        7 |       12 |       4 |     70.6% |
| clustermanagementtoolkit/infogetters/get\_node\_addresses.py                               |         32 |        8 |       16 |       6 |     70.8% |
| clustermanagementtoolkit/generators/map\_value.py                                          |        106 |       26 |       58 |      11 |     73.8% |
| clustermanagementtoolkit/ansible\_helper/ansible\_run\_playbook\_on\_selection.py          |         27 |        5 |       12 |       5 |     74.4% |
| clustermanagementtoolkit/logparser/init\_parser\_list.py                                   |        136 |       36 |       58 |       9 |     74.7% |
| clustermanagementtoolkit/cmtio\_yaml/json\_loads.py                                        |         12 |        3 |        4 |       1 |     75.0% |
| clustermanagementtoolkit/generators/generator\_timestamp.py                                |         12 |        3 |        0 |       0 |     75.0% |
| clustermanagementtoolkit/cmtio/secure\_symlink.py                                          |         65 |       14 |       28 |       3 |     75.3% |
| clustermanagementtoolkit/logparser/key\_value\_with\_leading\_message.py                   |         47 |        8 |       18 |       6 |     75.4% |
| clustermanagementtoolkit/formatters/format\_cel.py                                         |         15 |        3 |        2 |       1 |     76.5% |
| clustermanagementtoolkit/formatters/format\_rego.py                                        |         15 |        3 |        2 |       1 |     76.5% |
| clustermanagementtoolkit/cmtlib/read\_cmtconfig.py                                         |         23 |        3 |        8 |       2 |     77.4% |
| clustermanagementtoolkit/generators/generator\_list.py                                     |          9 |        2 |        0 |       0 |     77.8% |
| clustermanagementtoolkit/datagetters/datagetter\_container\_status.py                      |         51 |        8 |       26 |       5 |     77.9% |
| clustermanagementtoolkit/ansithemeprint/init\_ansithemeprint.py                            |         38 |        8 |        8 |       0 |     78.3% |
| clustermanagementtoolkit/logparser/http.py                                                 |        154 |       26 |       46 |      10 |     79.0% |
| clustermanagementtoolkit/ansible\_helper/ansible\_get\_inventory\_pretty.py                |         75 |       16 |       42 |       2 |     79.5% |
| clustermanagementtoolkit/ansible\_helper/ansible\_get\_logs.py                             |         16 |        3 |        4 |       1 |     80.0% |
| clustermanagementtoolkit/cmtlib/datetime\_to\_timestamp.py                                 |         20 |        3 |       10 |       3 |     80.0% |
| clustermanagementtoolkit/curses\_helper/get\_tagged\_objects.py                            |          5 |        1 |        0 |       0 |     80.0% |
| clustermanagementtoolkit/curses\_helper/in\_tagged\_items.py                               |          5 |        1 |        0 |       0 |     80.0% |
| clustermanagementtoolkit/itemgetters/get\_list\_fields.py                                  |         83 |       14 |       52 |       9 |     80.0% |
| clustermanagementtoolkit/ansible\_helper/ansible\_print\_play\_results.py                  |         71 |        9 |       40 |      13 |     80.2% |
| clustermanagementtoolkit/cmtlib/split\_match\_label\_selector.py                           |         15 |        3 |        6 |       1 |     81.0% |
| clustermanagementtoolkit/logparser/iptables.py                                             |         59 |        9 |       34 |       6 |     81.7% |
| clustermanagementtoolkit/formatters/format\_yaml.py                                        |         75 |       13 |       24 |       5 |     81.8% |
| clustermanagementtoolkit/logparser/split\_glog.py                                          |         45 |        7 |       16 |       2 |     82.0% |
| clustermanagementtoolkit/logparser/compile\_override\_rules.py                             |         23 |        4 |        6 |       1 |     82.8% |
| clustermanagementtoolkit/cluster\_actions/get\_control\_planes.py                          |         29 |        4 |       12 |       3 |     82.9% |
| clustermanagementtoolkit/cmtio\_yaml/secure\_read\_yaml\_all.py                            |         22 |        3 |        2 |       1 |     83.3% |
| clustermanagementtoolkit/cmtio/secure\_copy.py                                             |         46 |        8 |       10 |       1 |     83.9% |
| clustermanagementtoolkit/cmtio/secure\_write\_string.py                                    |         46 |        5 |       18 |       5 |     84.4% |
| clustermanagementtoolkit/itemgetters/get\_strings\_from\_string.py                         |         22 |        3 |       10 |       2 |     84.4% |
| clustermanagementtoolkit/ansible\_helper/ansible\_get\_groups.py                           |         11 |        2 |        2 |       0 |     84.6% |
| clustermanagementtoolkit/itemgetters/get\_package\_version\_list.py                        |         13 |        2 |        0 |       0 |     84.6% |
| clustermanagementtoolkit/listgetters\_async/get\_kubernetes\_list.py                       |         48 |        5 |       18 |       3 |     84.8% |
| clustermanagementtoolkit/curses\_helper/addthemearray.py                                   |         24 |        3 |        4 |       1 |     85.7% |
| clustermanagementtoolkit/generators/format\_selector.py                                    |         75 |        6 |       50 |      11 |     86.4% |
| clustermanagementtoolkit/datagetters/datagetter\_pod\_status.py                            |         89 |        7 |       52 |       7 |     87.2% |
| clustermanagementtoolkit/cmtlib/make\_cel\_expression.py                                   |         10 |        0 |        6 |       2 |     87.5% |
| clustermanagementtoolkit/formatters/format\_go.py                                          |          8 |        1 |        0 |       0 |     87.5% |
| clustermanagementtoolkit/cmtvalidators/validate\_argument.py                               |        127 |       13 |       78 |       4 |     87.8% |
| clustermanagementtoolkit/generators/get\_formatting.py                                     |         46 |        6 |       28 |       1 |     87.8% |
| clustermanagementtoolkit/ansible\_helper/ansible\_get\_inventory\_dict.py                  |         21 |        2 |        4 |       1 |     88.0% |
| clustermanagementtoolkit/generators/format\_numerical\_with\_units.py                      |         55 |        4 |       30 |       6 |     88.2% |
| clustermanagementtoolkit/ansible\_helper/ansible\_results\_extract.py                      |         63 |        5 |       40 |       7 |     88.3% |
| clustermanagementtoolkit/generators/generator\_hex.py                                      |         22 |        1 |        4 |       2 |     88.5% |
| clustermanagementtoolkit/generators/format\_list.py                                        |        104 |       10 |       54 |       4 |     88.6% |
| clustermanagementtoolkit/itemgetters/get\_affinity.py                                      |         43 |        3 |       22 |       4 |     89.2% |
| clustermanagementtoolkit/infogetters/transform\_list.py                                    |         82 |        5 |       58 |      10 |     89.3% |
| clustermanagementtoolkit/logparser/tab\_separated.py                                       |         57 |        5 |       18 |       3 |     89.3% |
| clustermanagementtoolkit/ansible\_helper/populate\_playbooks\_from\_paths.py               |         36 |        4 |       12 |       1 |     89.6% |
| clustermanagementtoolkit/cmtio\_yaml/secure\_read\_yaml.py                                 |         28 |        3 |        2 |       0 |     90.0% |
| clustermanagementtoolkit/generators/format\_address.py                                     |         45 |        3 |       26 |       4 |     90.1% |
| clustermanagementtoolkit/ansible\_helper/ansible\_ping.py                                  |         33 |        2 |        8 |       2 |     90.2% |
| clustermanagementtoolkit/cmtio\_yaml/ruyaml\_dump\_to\_string.py                           |         45 |        4 |       18 |       2 |     90.5% |
| clustermanagementtoolkit/logparser/directory.py                                            |         73 |        6 |       32 |       4 |     90.5% |
| clustermanagementtoolkit/formatters/format\_haproxy.py                                     |         41 |        3 |       12 |       2 |     90.6% |
| clustermanagementtoolkit/ansithemeprint/ansithemeprint\_formatted.py                       |         59 |        3 |       26 |       5 |     90.6% |
| clustermanagementtoolkit/networkio/verify\_checksum.py                                     |         40 |        3 |       24 |       3 |     90.6% |
| clustermanagementtoolkit/infogetters/\_\_process\_timestamp.py                             |         27 |        2 |       16 |       2 |     90.7% |
| clustermanagementtoolkit/formatters/render\_markdown.py                                    |        200 |       14 |      102 |      10 |     90.7% |
| clustermanagementtoolkit/cmtlib/check\_versions\_apt.py                                    |         57 |        4 |       30 |       2 |     90.8% |
| clustermanagementtoolkit/cmtio/secure\_which.py                                            |         42 |        3 |       24 |       3 |     90.9% |
| clustermanagementtoolkit/itemgetters/get\_selector\_list.py                                |         28 |        2 |       16 |       2 |     90.9% |
| clustermanagementtoolkit/logparser/seconds\_severity\_facility.py                          |         20 |        1 |        2 |       1 |     90.9% |
| clustermanagementtoolkit/cmtio\_yaml/secure\_write\_yaml.py                                |         22 |        2 |        2 |       0 |     91.7% |
| clustermanagementtoolkit/cmtvalidators/validate\_fqdn.py                                   |         76 |        6 |       46 |       2 |     91.8% |
| clustermanagementtoolkit/formatters/identify\_data.py                                      |        133 |        6 |       60 |       7 |     92.2% |
| clustermanagementtoolkit/cmtio/secure\_read.py                                             |         37 |        3 |       16 |       1 |     92.5% |
| clustermanagementtoolkit/cni\_data/\_\_init\_\_.py                                         |         81 |        0 |       40 |       9 |     92.6% |
| clustermanagementtoolkit/curses\_helper/percentagebar.py                                   |         22 |        1 |        6 |       1 |     92.9% |
| clustermanagementtoolkit/ansible\_helper/ansible\_remove\_groups.py                        |         31 |        2 |       12 |       1 |     93.0% |
| clustermanagementtoolkit/logparser/custom\_override\_severity.py                           |         54 |        3 |       32 |       3 |     93.0% |
| clustermanagementtoolkit/kubernetes\_helper/kubectl\_get\_version.py                       |         27 |        1 |        2 |       1 |     93.1% |
| clustermanagementtoolkit/cmtlib/decode\_value.py                                           |         33 |        2 |       12 |       1 |     93.3% |
| clustermanagementtoolkit/cmtlog/set\_level.py                                              |         18 |        1 |       12 |       1 |     93.3% |
| clustermanagementtoolkit/cmtvalidators/validator\_path.py                                  |         22 |        1 |        8 |       1 |     93.3% |
| clustermanagementtoolkit/infogetters/process\_value.py                                     |         94 |        5 |       62 |       5 |     93.6% |
| clustermanagementtoolkit/infogetters/get\_node\_info.py                                    |         28 |        1 |        4 |       1 |     93.8% |
| clustermanagementtoolkit/ansible\_helper/ansible\_unset\_hostvars.py                       |         22 |        1 |       12 |       1 |     94.1% |
| clustermanagementtoolkit/cmtio/secure\_mkdir.py                                            |         28 |        1 |        6 |       1 |     94.1% |
| clustermanagementtoolkit/cmtlib/make\_set\_expression\_list.py                             |         64 |        3 |       38 |       3 |     94.1% |
| clustermanagementtoolkit/ansithemeprint/ansithemeinput.py                                  |         27 |        1 |        8 |       1 |     94.3% |
| clustermanagementtoolkit/ansithemeprint/ansithemeinput\_password.py                        |         28 |        1 |        8 |       1 |     94.4% |
| clustermanagementtoolkit/infogetters/get\_key\_value\_info.py                              |         26 |        1 |       10 |       1 |     94.4% |
| clustermanagementtoolkit/cmtvalidators/validator\_cidr.py                                  |         30 |        2 |        8 |       0 |     94.7% |
| clustermanagementtoolkit/datagetters/datagetter\_api\_support.py                           |         26 |        1 |       12 |       1 |     94.7% |
| clustermanagementtoolkit/curses\_helper/generate\_heatmap.py                               |         29 |        1 |       10 |       1 |     94.9% |
| clustermanagementtoolkit/kubernetes\_helper/get\_node\_roles.py                            |         14 |        0 |        6 |       1 |     95.0% |
| clustermanagementtoolkit/generators/format\_address\_with\_port.py                         |         42 |        1 |       20 |       2 |     95.2% |
| clustermanagementtoolkit/cmtio/secure\_rmdir.py                                            |         32 |        1 |       10 |       1 |     95.2% |
| clustermanagementtoolkit/itemgetters/get\_list\_as\_list.py                                |         60 |        2 |       46 |       3 |     95.3% |
| clustermanagementtoolkit/formatters/format\_key\_value.py                                  |         70 |        3 |       40 |       2 |     95.5% |
| clustermanagementtoolkit/listgetters/get\_metrics\_list.py                                 |         32 |        1 |       12 |       1 |     95.5% |
| clustermanagementtoolkit/itemgetters/get\_key\_value.py                                    |         29 |        1 |       16 |       1 |     95.6% |
| clustermanagementtoolkit/listgetters/listgetter\_matchrules.py                             |         30 |        0 |       16 |       2 |     95.7% |
| clustermanagementtoolkit/networkio/get\_github\_version.py                                 |         36 |        2 |       12 |       0 |     95.8% |
| clustermanagementtoolkit/ansithemeprint/ansithemestr.py                                    |         71 |        2 |       26 |       2 |     95.9% |
| clustermanagementtoolkit/formatters/format\_fluentbit.py                                   |         34 |        0 |       16 |       2 |     96.0% |
| clustermanagementtoolkit/generators/format\_toleration.py                                  |         49 |        1 |       26 |       2 |     96.0% |
| clustermanagementtoolkit/infogetters/get\_obj\_regex.py                                    |         30 |        0 |       20 |       2 |     96.0% |
| clustermanagementtoolkit/checks/check\_insecure\_kube\_config\_options.py                  |         39 |        1 |       12 |       1 |     96.1% |
| clustermanagementtoolkit/cmtlib/timestamp\_to\_datetime.py                                 |         37 |        1 |       14 |       1 |     96.1% |
| clustermanagementtoolkit/itemgetters/get\_prepopulated\_list.py                            |         39 |        0 |       12 |       2 |     96.1% |
| clustermanagementtoolkit/cmtlib/normalise\_mem\_bytes\_to\_str.py                          |         16 |        0 |       10 |       1 |     96.2% |
| clustermanagementtoolkit/infogetters/get\_obj\_remap.py                                    |         35 |        1 |       22 |       1 |     96.5% |
| clustermanagementtoolkit/commandparser/\_\_sub\_usage.py                                   |         62 |        2 |       26 |       1 |     96.6% |
| clustermanagementtoolkit/ansible\_helper/ansible\_add\_hosts.py                            |         42 |        2 |       18 |       0 |     96.7% |
| clustermanagementtoolkit/reexecutor/\_\_init\_\_.py                                        |         69 |        1 |       26 |       2 |     96.8% |
| clustermanagementtoolkit/generators/get\_formatter.py                                      |         52 |        1 |       12 |       1 |     96.9% |
| clustermanagementtoolkit/cmtlib/age\_to\_seconds.py                                        |         24 |        0 |       12 |       1 |     97.2% |
| clustermanagementtoolkit/kubernetes\_helper/guess\_kind.py                                 |         47 |        1 |       28 |       1 |     97.3% |
| clustermanagementtoolkit/listgetters/listgetter\_path.py                                   |         91 |        1 |       60 |       3 |     97.4% |
| clustermanagementtoolkit/formatters/themearray\_formatter.py                               |         60 |        1 |       20 |       1 |     97.5% |
| clustermanagementtoolkit/infogetters/get\_promrules\_info.py                               |         31 |        0 |       14 |       1 |     97.8% |
| clustermanagementtoolkit/cmttypes/deep\_get\_list.py                                       |         32 |        1 |       24 |       0 |     98.2% |
| clustermanagementtoolkit/itemgetters/get\_dict\_list.py                                    |         35 |        0 |       22 |       1 |     98.2% |
| clustermanagementtoolkit/commandparser/parse\_commandline.py                               |        129 |        1 |       54 |       2 |     98.4% |
| clustermanagementtoolkit/cmtvalidators/validate\_name.py                                   |         45 |        0 |       30 |       1 |     98.7% |
| clustermanagementtoolkit/formatters/format\_markdown\_table.py                             |         68 |        0 |       18 |       1 |     98.8% |
| clustermanagementtoolkit/logparser/custom\_splitter.py                                     |         97 |        0 |       36 |       1 |     99.2% |
| clustermanagementtoolkit/curses\_helper/themestr.py                                        |        165 |        0 |       54 |       1 |     99.5% |
| clustermanagementtoolkit/commandparser/\_\_usage.py                                        |        221 |        1 |      164 |       0 |     99.7% |
| clustermanagementtoolkit/\_\_init\_\_.py                                                   |          0 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/about/\_\_init\_\_.py                                             |         17 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/\_\_ansible\_create\_inventory.py                 |         27 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/\_\_init\_\_.py                                   |         29 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/ansible\_create\_groups.py                        |         24 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/ansible\_extract\_failure.py                      |         39 |        0 |       30 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/ansible\_get\_groups\_by\_host.py                 |          9 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/ansible\_get\_hosts\_by\_group.py                 |          9 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/ansible\_helper\_types.py                         |          7 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/ansible\_print\_action\_summary.py                |         26 |        0 |       14 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/ansible\_print\_task\_results.py                  |         37 |        0 |       24 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/ansible\_remove\_hosts.py                         |         17 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/ansible\_set\_groupvars.py                        |         23 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/ansible\_set\_hostvars.py                         |         21 |        0 |       10 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/ansible\_set\_vars.py                             |         23 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/ansible\_unset\_groupvars.py                      |         24 |        0 |       14 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/get\_playbook\_path.py                            |         30 |        0 |       14 |       0 |    100.0% |
| clustermanagementtoolkit/ansible\_helper/populate\_playbooks\_from\_filenames.py           |          9 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/ansithemeprint/\_\_init\_\_.py                                    |         13 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/ansithemeprint/ansithemearray\_to\_str.py                         |         35 |        0 |       18 |       0 |    100.0% |
| clustermanagementtoolkit/ansithemeprint/ansithemeprint.py                                  |         29 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/ansithemeprint/ansithemestr\_join\_list.py                        |         21 |        0 |       10 |       0 |    100.0% |
| clustermanagementtoolkit/ansithemeprint/clear\_screen.py                                   |         11 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/ansithemeprint/theme.py                                           |         13 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/ansithemeprint/themearray\_len.py                                 |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/ansithemeprint/themearray\_ljust.py                               |          7 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/ansithemeprint/themearray\_override\_formatting.py                |         10 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/checks/\_\_init\_\_.py                                            |         12 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/checks/check\_ansible\_dir\_permissions.py                        |         51 |        0 |       18 |       0 |    100.0% |
| clustermanagementtoolkit/checks/check\_client\_server\_version\_match.py                   |         82 |        0 |       24 |       0 |    100.0% |
| clustermanagementtoolkit/checks/check\_disable\_strict\_host\_key\_checking.py             |         25 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/checks/check\_known\_hosts\_hashing.py                            |         30 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/checks/check\_netrc\_permissions.py                               |         41 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/checks/check\_sudo\_configuration.py                              |         53 |        0 |       22 |       0 |    100.0% |
| clustermanagementtoolkit/cluster\_actions/\_\_init\_\_.py                                  |         10 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtio/\_\_init\_\_.py                                             |         16 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtio/check\_path.py                                              |        121 |        0 |       74 |       0 |    100.0% |
| clustermanagementtoolkit/cmtio/execute\_command.py                                         |          7 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/cmtio/execute\_command\_with\_response.py                         |          8 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/cmtio/expand\_path.py                                             |         34 |        0 |       24 |       0 |    100.0% |
| clustermanagementtoolkit/cmtio/join\_securitystatus\_set.py                                |          8 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/cmtio/secure\_read\_string.py                                     |          6 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtio/secure\_rm.py                                               |         24 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/cmtio\_yaml/\_\_init\_\_.py                                       |          7 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/\_\_init\_\_.py                                            |         43 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/check\_allowlist.py                                        |         16 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/chunk\_list.py                                             |         11 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/clamp.py                                                   |          8 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/cmtconfig.py                                               |          2 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/disksize\_to\_human.py                                     |         10 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/get\_since.py                                              |         14 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/identify\_distro.py                                        |         38 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/lstrip\_count.py                                           |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/make\_label\_selector.py                                   |          6 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/make\_label\_selector\_set\_expression.py                  |         10 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/make\_set\_expression.py                                   |          8 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/next\_option.py                                            |          9 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/none\_timestamp.py                                         |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/normalise\_cpu\_usage\_to\_millicores.py                   |         16 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/normalise\_mem\_to\_bytes.py                               |         13 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/populate\_template.py                                      |         13 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/read\_configdir.py                                         |         16 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/reformat\_timestamp.py                                     |          9 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/replace\_newlines.py                                       |          9 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/replace\_quotes.py                                         |          8 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/rstrip\_count.py                                           |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/seconds\_to\_age.py                                        |         42 |        0 |       24 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/split\_msg.py                                              |         10 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/strip\_ansicodes.py                                        |          7 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/substitute\_list.py                                        |          5 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/substitute\_string.py                                      |          6 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/versiontuple.py                                            |          7 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib/wrap\_line.py                                              |         22 |        0 |       14 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib\_ext/\_\_init\_\_.py                                       |          2 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlib\_ext/get\_package\_versions.py                             |         29 |        0 |       14 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlog/\_\_init\_\_.py                                            |          6 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlog/log.py                                                     |         45 |        0 |       20 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlog/log\_array\_to\_string.py                                  |         15 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlog/logger.py                                                  |          6 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlog/set\_logger.py                                             |         15 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtpaths/\_\_init\_\_.py                                          |         90 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmttypes/\_\_init\_\_.py                                          |         15 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmttypes/cmttypes\_types.py                                       |         84 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmttypes/deep\_get.py                                             |         12 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/cmttypes/deep\_get\_str\_tuple\_paths.py                          |         20 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/cmttypes/deep\_get\_with\_fallback.py                             |         14 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/cmttypes/deep\_pop.py                                             |         11 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/cmttypes/deep\_set.py                                             |         17 |        0 |       10 |       0 |    100.0% |
| clustermanagementtoolkit/cmttypes/dictpath.py                                              |          2 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmttypes/exceptions.py                                            |        155 |        0 |       42 |       0 |    100.0% |
| clustermanagementtoolkit/cmttypes/filepath.py                                              |         71 |        0 |       16 |       0 |    100.0% |
| clustermanagementtoolkit/cmttypes/get\_loglevel\_names.py                                  |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmttypes/loglevel\_to\_name.py                                    |          7 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/cmttypes/name\_to\_loglevel.py                                    |          7 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/cmttypes/reformat\_msg.py                                         |          8 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/cmttypes/validate\_args.py                                        |         90 |        0 |       54 |       0 |    100.0% |
| clustermanagementtoolkit/cmtvalidators/\_\_init\_\_.py                                     |          9 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtvalidators/set\_programname.py                                 |          6 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtvalidators/validator\_bool.py                                  |         19 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/cmtvalidators/validator\_int.py                                   |         32 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/cmtvalidators/validator\_taint.py                                 |         43 |        0 |       20 |       0 |    100.0% |
| clustermanagementtoolkit/commandparser/\_\_command\_usage.py                               |          6 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/commandparser/\_\_find\_command.py                                |         25 |        0 |       10 |       0 |    100.0% |
| clustermanagementtoolkit/commandparser/\_\_init\_\_.py                                     |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/commandparser/\_\_version.py                                      |         13 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/commandparser/commandparser\_types.py                             |         17 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/\_\_init\_\_.py                                    |         51 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/color\_log\_severity.py                            |          5 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/color\_status\_group.py                            |         14 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/curses\_globals.py                                 |         12 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/curses\_helper\_types.py                           |          7 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/format\_helptext.py                                |          8 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/get\_labels.py                                     |         11 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/get\_mousemask.py                                  |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/get\_theme\_ref.py                                 |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/map\_key.py                                        |         39 |        0 |       18 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/scrollbar\_horizontal.py                           |         36 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/scrollbar\_vertical.py                             |         37 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/set\_mousemask.py                                  |          5 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/themearray\_compact.py                             |         21 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/themearray\_detab.py                               |         27 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/themearray\_flatten.py                             |         17 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/themearray\_len.py                                 |          6 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/themearray\_lstrip.py                              |         11 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/themearray\_replace.py                             |         17 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/themearray\_rstrip.py                              |         11 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/themearray\_select.py                              |         18 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/themearray\_split.py                               |         15 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/themearray\_strip.py                               |          5 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/themearray\_to\_string.py                          |         11 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/themearray\_truncate.py                            |         20 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/themearray\_wrap\_line.py                          |         36 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/themeattr\_to\_curses\_merged.py                   |          5 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/themestring\_to\_cursestuple.py                    |         10 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/window\_tee\_hline.py                              |         19 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/curses\_helper/window\_tee\_vline.py                              |         19 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/datagetters/\_\_init\_\_.py                                       |         13 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/datagetters/datagetter\_deprecated\_api.py                        |         11 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/datagetters/datagetter\_endpoint\_ips.py                          |         21 |        0 |       10 |       0 |    100.0% |
| clustermanagementtoolkit/datagetters/datagetter\_eps\_endpoints.py                         |         18 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/datagetters/datagetter\_metrics.py                                |         12 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/fieldgetters/\_\_init\_\_.py                                      |          5 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/fieldgetters/fieldgetter\_api\_server\_version.py                 |         17 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/fieldgetters/fieldgetter\_executable\_version.py                  |         30 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/fieldgetters/fieldgetter\_kubernetes\_object\_version.py          |         23 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/\_\_init\_\_.py                                        |         40 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/\_\_str\_representer.py                                |          5 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/apply\_focus\_filter.py                                |         15 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/colorschemes.py                                        |         29 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_binary.py                                      |          6 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_crt.py                                         |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_css.py                                         |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_diff.py                                        |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_dmesg.py                                       |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_docker.py                                      |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_generic.py                                     |         19 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_html.py                                        |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_ini.py                                         |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_javascript.py                                  |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_known\_hosts.py                                |         15 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_mosquitto.py                                   |         14 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_nginx.py                                       |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_none.py                                        |         12 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_powershell.py                                  |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_promql.py                                      |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_pygments\_generic.py                           |         18 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_python.py                                      |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_python\_traceback.py                           |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_shellscript.py                                 |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_toml.py                                        |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/format\_xml.py                                         |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/map\_dataformat.py                                     |         37 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/formatters/reformat\_json.py                                      |          7 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/generators/\_\_init\_\_.py                                        |         24 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/generators/align\_and\_pad.py                                     |         17 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/generators/builtin\_fields.py                                     |          6 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/generators/field\_formatter\_allowlist.py                         |         10 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/generators/format\_special.py                                     |         20 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/generators/format\_timestamp.py                                   |         21 |        0 |       10 |       0 |    100.0% |
| clustermanagementtoolkit/generators/format\_uri.py                                         |         47 |        0 |       22 |       0 |    100.0% |
| clustermanagementtoolkit/generators/format\_version.py                                     |         32 |        0 |       14 |       0 |    100.0% |
| clustermanagementtoolkit/generators/formatter\_to\_generator.py                            |         17 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/generators/generator\_basic.py                                    |         26 |        0 |       10 |       0 |    100.0% |
| clustermanagementtoolkit/generators/generator\_numerical\_with\_units.py                   |         23 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/generators/generator\_value\_mapper.py                            |         15 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/generators/generator\_version.py                                  |         16 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/generators/generators\_types.py                                   |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/github\_tags/\_\_init\_\_.py                                      |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/helptexts/\_\_init\_\_.py                                         |         24 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/infogetters/\_\_init\_\_.py                                       |         40 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/infogetters/\_\_process\_string.py                                |          8 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/infogetters/filter\_data.py                                       |         39 |        0 |       22 |       0 |    100.0% |
| clustermanagementtoolkit/infogetters/format\_controller.py                                 |         17 |        0 |       10 |       0 |    100.0% |
| clustermanagementtoolkit/infogetters/get\_auth\_rule\_info.py                              |         40 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/infogetters/get\_limit\_info.py                                   |         29 |        0 |       16 |       0 |    100.0% |
| clustermanagementtoolkit/infogetters/get\_obj\_dictlist.py                                 |         16 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/infogetters/get\_obj\_list.py                                     |         20 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/infogetters/get\_rq\_item\_info.py                                |         15 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/infogetters/get\_subsets\_info.py                                 |         54 |        0 |       44 |       0 |    100.0% |
| clustermanagementtoolkit/infogetters/get\_themearrays.py                                   |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/infogetters/infogetter\_allowlist.py                              |         20 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/infogetters/transform\_filter.py                                  |          7 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/infogetters/when\_filter.py                                       |        102 |        0 |       68 |       0 |    100.0% |
| clustermanagementtoolkit/itemgetters/\_\_init\_\_.py                                       |         23 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/itemgetters/get\_conditions.py                                    |         20 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/itemgetters/get\_endpoint\_ips.py                                 |         19 |        0 |       14 |       0 |    100.0% |
| clustermanagementtoolkit/itemgetters/get\_events.py                                        |         17 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/itemgetters/get\_image\_list.py                                   |         20 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/itemgetters/get\_kubernetes\_objects.py                           |         70 |        0 |       30 |       0 |    100.0% |
| clustermanagementtoolkit/itemgetters/get\_list\_as\_string.py                              |         14 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/itemgetters/get\_pod\_configmaps.py                               |         58 |        0 |       40 |       0 |    100.0% |
| clustermanagementtoolkit/itemgetters/get\_pv\_type.py                                      |          8 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/itemgetters/get\_resource\_list.py                                |         12 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/itemgetters/get\_security\_context.py                             |         15 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/itemgetters/get\_svc\_port\_target\_endpoints.py                  |         31 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/itemgetters/get\_tolerations.py                                   |          9 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/itemgetters/get\_volume\_properties.py                            |         24 |        0 |       10 |       0 |    100.0% |
| clustermanagementtoolkit/itemgetters/itemgetter\_allowlist.py                              |         22 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/kubernetes\_helper/\_\_init\_\_.py                                |         17 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/kubernetes\_helper/get\_image\_version.py                         |          7 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/kubernetes\_helper/get\_node\_status.py                           |         35 |        0 |       18 |       0 |    100.0% |
| clustermanagementtoolkit/kubernetes\_helper/kind\_tuple\_to\_name.py                       |         10 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/kubernetes\_helper/update\_api\_status.py                         |         11 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/kubernetes\_resources/\_\_init\_\_.py                             |          5 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/\_\_init\_\_.py                                       |         22 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/check\_matchlist.py                                   |         11 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/get\_device\_model.py                                 |         10 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/get\_ingress\_rule\_list.py                           |         25 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/get\_netpol\_rule\_list.py                            |         52 |        0 |       26 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/get\_pv\_status.py                                    |         18 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/listgetter\_allowlist.py                              |         22 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/listgetter\_ansible\_volumes.py                       |         37 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/listgetter\_configmap\_data.py                        |         18 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/listgetter\_dict\_list.py                             |         29 |        0 |       18 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/listgetter\_feature\_gates.py                         |         17 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/listgetter\_join\_dicts\_to\_list.py                  |         24 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/listgetter\_join\_lists.py                            |         18 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/listgetter\_noop.py                                   |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/listgetter\_policy\_rules.py                          |         57 |        0 |       24 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters/split\_matchlist.py                                   |         14 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters\_async/\_\_init\_\_.py                                |          5 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters\_async/listgetter\_async\_allowlist.py                |          5 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/listgetters\_async/listgetter\_async\_postprocessor\_allowlist.py |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/\_\_init\_\_.py                                         |         37 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/get\_parser\_list.py                                    |          8 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/init\_logparser\_configuration.py                       |         10 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/is\_timestamp.py                                        |          5 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/letter\_to\_severity.py                                 |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/logparser\_types.py                                     |         20 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/lvl\_to\_4letter\_severity.py                           |          4 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/lvl\_to\_letter\_severity.py                            |          4 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/lvl\_to\_word\_severity.py                              |          4 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/match\_block\_end.py                                    |         38 |        0 |       32 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/match\_block\_start.py                                  |         40 |        0 |       32 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/match\_name.py                                          |         18 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/modinfo.py                                              |         17 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/month\_to\_numerical.py                                 |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/severity\_to\_string.py                                 |         20 |        0 |       12 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/split\_bracketed\_severity.py                           |         14 |        0 |        4 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/split\_iso\_timestamp.py                                |         71 |        0 |       16 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/str\_3letter\_to\_severity.py                           |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/str\_4letter\_to\_severity.py                           |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/str\_to\_severity.py                                    |         16 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/strip\_iso\_timestamp.py                                |          5 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/strip\_iso\_timestamp\_with\_tz.py                      |          6 |        0 |        2 |       0 |    100.0% |
| clustermanagementtoolkit/logparser/sysctl.py                                               |         24 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/networkio/\_\_init\_\_.py                                         |          8 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/networkio/candidate\_version\_function\_allowlist.py              |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/networkio/get\_netrc\_token.py                                    |         23 |        0 |       10 |       0 |    100.0% |
| clustermanagementtoolkit/networkio/reformat\_github\_release\_notes.py                     |         16 |        0 |        8 |       0 |    100.0% |
| clustermanagementtoolkit/networkio/reformatter\_allowlist.py                               |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/objgetters/\_\_init\_\_.py                                        |          6 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/objgetters/objgetter\_ansible\_facts.py                           |         17 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/objgetters/objgetter\_ansible\_log.py                             |         42 |        0 |        6 |       0 |    100.0% |
| clustermanagementtoolkit/objgetters/objgetter\_journalctl\_log.py                          |          5 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/pvtypes/\_\_init\_\_.py                                           |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/recommended\_permissions/\_\_init\_\_.py                          |          9 |        0 |        0 |       0 |    100.0% |
| **TOTAL**                                                                                  |  **20347** | **7307** | **8612** | **477** | **60.5%** |

### Flake8 Results for v0.8.11

Commandline: `flake8 --max-line-length 100 --ignore F841,W503 --statistics`.
Execute with `make flake8`.

Version: 7.3.0

Output:

No output.

### mypy Results for v0.8.11

Commandline: `mypy --follow-imports silent --explicit-package-bases --ignore-missing --disallow-untyped-calls --disallow-untyped-defs --disallow-incomplete-defs --check-untyped-defs --disallow-untyped-decorators --warn-redundant-casts --warn-unused-ignores`.
Execute with `make mypy-markdown`.

Version: 2.4.0

| Source file                                          | Score                                           |
| :--------------------------------------------------- | :---------------------------------------------- |
| **cmt.py**                                           | **Success: no issues found in 1 source file**   |
| **cmtadm.py**                                        | **Success: no issues found in 1 source file**   |
| **cmt-install.py**                                   | **Success: no issues found in 1 source file**   |
| **cmtinv.py**                                        | **Success: no issues found in 1 source file**   |
| **cmu.py**                                           | **Success: no issues found in 1 source file**   |
| **clustermanagementtoolkit/about**                   | **Success: no issues found in 1 source file**   |
| **clustermanagementtoolkit/ansithemeprint**          | **Success: no issues found in 14 source files** |
| **clustermanagementtoolkit/cluster_actions**         | **Success: no issues found in 10 source files** |
| **clustermanagementtoolkit/cmtio_yaml**              | **Success: no issues found in 7 source files**  |
| **clustermanagementtoolkit/cmtlog**                  | **Success: no issues found in 6 source files**  |
| **clustermanagementtoolkit/cmttypes**                | **Success: no issues found in 17 source files** |
| **clustermanagementtoolkit/cni_data**                | **Success: no issues found in 1 source file**   |
| **clustermanagementtoolkit/curses_helper**           | **Success: no issues found in 51 source files** |
| **clustermanagementtoolkit/fieldgetters**            | **Success: no issues found in 4 source files**  |
| **clustermanagementtoolkit/generators**              | **Success: no issues found in 39 source files** |
| **clustermanagementtoolkit/helptexts**               | **Success: no issues found in 1 source file**   |
| **clustermanagementtoolkit/kubernetes_helper**       | **Success: no issues found in 20 source files** |
| **clustermanagementtoolkit/listgetters**             | **Success: no issues found in 28 source files** |
| **clustermanagementtoolkit/logparser**               | **Success: no issues found in 49 source files** |
| **clustermanagementtoolkit/objgetters**              | **Success: no issues found in 4 source files**  |
| **clustermanagementtoolkit/reexecutor**              | **Success: no issues found in 1 source file**   |
| **clustermanagementtoolkit/ansible_helper**          | **Success: no issues found in 31 source files** |
| **clustermanagementtoolkit/checks**                  | **Success: no issues found in 13 source files** |
| **clustermanagementtoolkit/cmtio**                   | **Success: no issues found in 16 source files** |
| **clustermanagementtoolkit/cmtlib**                  | **Success: no issues found in 43 source files** |
| **clustermanagementtoolkit/cmtlib_ext**              | **Success: no issues found in 2 source files**  |
| **clustermanagementtoolkit/cmtpaths**                | **Success: no issues found in 1 source file**   |
| **clustermanagementtoolkit/cmtvalidators**           | **Success: no issues found in 10 source files** |
| **clustermanagementtoolkit/commandparser**           | **Success: no issues found in 8 source files**  |
| **clustermanagementtoolkit/datagetters**             | **Success: no issues found in 9 source files**  |
| **clustermanagementtoolkit/formatters**              | **Success: no issues found in 41 source files** |
| **clustermanagementtoolkit/github_tags**             | **Success: no issues found in 1 source file**   |
| **clustermanagementtoolkit/infogetters**             | **Success: no issues found in 43 source files** |
| **clustermanagementtoolkit/itemgetters**             | **Success: no issues found in 24 source files** |
| **clustermanagementtoolkit/kubernetes_resources**    | **Success: no issues found in 1 source file**   |
| **clustermanagementtoolkit/listgetters_async**       | **Success: no issues found in 7 source files**  |
| **clustermanagementtoolkit/networkio**               | **Success: no issues found in 10 source files** |
| **clustermanagementtoolkit/pvtypes**                 | **Success: no issues found in 1 source file**   |
| **clustermanagementtoolkit/recommended_permissions** | **Success: no issues found in 1 source file**   |

### Pylint Results for v0.8.11

Commandline: `pylint --py-version 3.11 --disable W0511, similarities --enable useless-suppression`.
Table generated with `make pylint-markdown`.

Version: 4.0.9

| Source file                                          |        Score |
| :--------------------------------------------------- | -----------: |
| **cmt.py**                                           | **10.00/10** |
| **cmtadm.py**                                        | **10.00/10** |
| **cmt-install.py**                                   | **10.00/10** |
| **cmtinv.py**                                        | **10.00/10** |
| **cmu.py**                                           | **10.00/10** |
| **clustermanagementtoolkit/about**                   | **10.00/10** |
| **clustermanagementtoolkit/ansithemeprint**          | **10.00/10** |
| **clustermanagementtoolkit/cluster_actions**         | **10.00/10** |
| **clustermanagementtoolkit/cmtio_yaml**              | **10.00/10** |
| **clustermanagementtoolkit/cmtlog**                  | **10.00/10** |
| **clustermanagementtoolkit/cmttypes**                | **10.00/10** |
| **clustermanagementtoolkit/cni_data**                | **10.00/10** |
| **clustermanagementtoolkit/curses_helper**           | **10.00/10** |
| **clustermanagementtoolkit/fieldgetters**            | **10.00/10** |
| **clustermanagementtoolkit/generators**              | **10.00/10** |
| **clustermanagementtoolkit/helptexts**               | **10.00/10** |
| **clustermanagementtoolkit/kubernetes_helper**       | **10.00/10** |
| **clustermanagementtoolkit/listgetters**             | **10.00/10** |
| **clustermanagementtoolkit/logparser**               | **10.00/10** |
| **clustermanagementtoolkit/objgetters**              | **10.00/10** |
| **clustermanagementtoolkit/reexecutor**              | **10.00/10** |
| **clustermanagementtoolkit/ansible_helper**          | **10.00/10** |
| **clustermanagementtoolkit/checks**                  | **10.00/10** |
| **clustermanagementtoolkit/cmtio**                   | **10.00/10** |
| **clustermanagementtoolkit/cmtlib**                  | **10.00/10** |
| **clustermanagementtoolkit/cmtlib_ext**              | **10.00/10** |
| **clustermanagementtoolkit/cmtpaths**                | **10.00/10** |
| **clustermanagementtoolkit/cmtvalidators**           | **10.00/10** |
| **clustermanagementtoolkit/commandparser**           | **10.00/10** |
| **clustermanagementtoolkit/datagetters**             | **10.00/10** |
| **clustermanagementtoolkit/formatters**              | **10.00/10** |
| **clustermanagementtoolkit/github_tags**             | **10.00/10** |
| **clustermanagementtoolkit/infogetters**             | **10.00/10** |
| **clustermanagementtoolkit/itemgetters**             | **10.00/10** |
| **clustermanagementtoolkit/kubernetes_resources**    | **10.00/10** |
| **clustermanagementtoolkit/listgetters_async**       | **10.00/10** |
| **clustermanagementtoolkit/networkio**               | **10.00/10** |
| **clustermanagementtoolkit/pvtypes**                 | **10.00/10** |
| **clustermanagementtoolkit/recommended_permissions** | **10.00/10** |

### Regexploit Results for v0.8.11

Commandline: `regexploit`.
Execute with `make regexploit`.

Version: 1.0.0

Output:

```
Running regexploit-py to check for ReDoS attacks

Checking executables
Processed 119 regexes

Checking libraries
Processed 130 regexes
```

### Ruff Results for v0.8.11

Commandline: `ruff check --target-version py39`.
Execute with `make ruff`.

Version: 0.16.10

Output:

File: cmt.py
All checks passed!
File: cmtadm.py
All checks passed!
File: cmt-install.py
All checks passed!
File: cmtinv.py
All checks passed!
File: cmu.py
All checks passed!
File: clustermanagementtoolkit/about
All checks passed!
File: clustermanagementtoolkit/ansithemeprint
All checks passed!
File: clustermanagementtoolkit/cluster_actions
All checks passed!
File: clustermanagementtoolkit/cmtio_yaml
All checks passed!
File: clustermanagementtoolkit/cmtlog
All checks passed!
File: clustermanagementtoolkit/cmttypes
All checks passed!
File: clustermanagementtoolkit/cni_data
All checks passed!
File: clustermanagementtoolkit/curses_helper
All checks passed!
File: clustermanagementtoolkit/fieldgetters
All checks passed!
File: clustermanagementtoolkit/generators
All checks passed!
File: clustermanagementtoolkit/helptexts
All checks passed!
File: clustermanagementtoolkit/kubernetes_helper
All checks passed!
File: clustermanagementtoolkit/listgetters
All checks passed!
File: clustermanagementtoolkit/logparser
All checks passed!
File: clustermanagementtoolkit/objgetters
All checks passed!
File: clustermanagementtoolkit/reexecutor
All checks passed!
File: clustermanagementtoolkit/ansible_helper
All checks passed!
File: clustermanagementtoolkit/checks
All checks passed!
File: clustermanagementtoolkit/cmtio
All checks passed!
File: clustermanagementtoolkit/cmtlib
All checks passed!
File: clustermanagementtoolkit/cmtlib_ext
All checks passed!
File: clustermanagementtoolkit/cmtpaths
All checks passed!
File: clustermanagementtoolkit/cmtvalidators
All checks passed!
File: clustermanagementtoolkit/commandparser
All checks passed!
File: clustermanagementtoolkit/datagetters
All checks passed!
File: clustermanagementtoolkit/formatters
All checks passed!
File: clustermanagementtoolkit/github_tags
All checks passed!
File: clustermanagementtoolkit/infogetters
All checks passed!
File: clustermanagementtoolkit/itemgetters
All checks passed!
File: clustermanagementtoolkit/kubernetes_resources
All checks passed!
File: clustermanagementtoolkit/listgetters_async
All checks passed!
File: clustermanagementtoolkit/networkio
All checks passed!
File: clustermanagementtoolkit/pvtypes
All checks passed!
File: clustermanagementtoolkit/recommended_permissions
All checks passed!

### Semgrep Results for v0.8.11

Commandline: `semgrep scan --exclude-rule "generic.secrets.security.detected-generic-secret.detected-generic-secret.semgrep-legacy.30980" --exclude-rule "python.flask.security.xss.audit.direct-use-of-jinja2.direct-use-of-jinja2" --exclude "*.yaml" --exclude "*.j2" --exclude "*.json" --timeout=0 --no-git-ignore`.
Execute with `make semgrep`.

Version: 1.190.0

Output:

```
┌──────────────┐
│ Scan Summary │
└──────────────┘
✅ Scan completed successfully.
 • Findings: 0 (0 blocking)
 • Rules run: 1197
 • Targets scanned: 1038
 • Parsed lines: ~100.0%
 • No ignore information available
Ran 1197 rules on 1038 files: 0 findings.
```

### validate_playbooks Results for v0.8.11

Version: 26.4.0

Commandline: `ansible-lint`.
Execute with: `make validate_playbooks`.

```
Passed: 0 failure(s), 0 warning(s) in 58 files processed of 58 encountered. Last profile that met the validation criteria was 'production'.
```

### validate_yaml Results for v0.8.11

Commandline: `tests/validate_yaml`.
Execute with: `make validate_yaml`.

Output:

```
Summary:
     fail: 0
     skip: 6
  success: 1330
    total: 1336
```

### YAMLlint Results for v0.8.11

Commandline: `yamllint`.
Execute with `make yamllint`.

Version: 1.38.0

Output:

No output.

* [v0.8.10](#v0810)
    * [Downloads](#downloads-for-v0810)
        * [Source Code](#source-code-for-v0810)
        * [Distro Packages](#distro-packages-for-v0810)
    * [General Release Notes](#general-release-notes-for-v0810)
    * [Urgent Upgrade Notes](#urgent-upgrade-notes-for-v0810)
    * [Changes by Component](#changes-by-component-in-v0810)
        * [Changes to _cmt_](#changes-to-cmt-in-v0810)
        * [Changes to _cmtadm_](#changes-to-cmtadm-in-v0810)
        * [Changes to _cmtinv_](#changes-to-cmtinv-in-v0810)
        * [Changes to _cmu_](#changes-to-cmu-in-v0810)
        * [Changes to other files](#changes-to-other-files-in-v0810)
    * [Known Regressions](#known-regressions-in-v0810)
    * [Dependencies](#dependencies-for-v0810)
    * [Test Results](#test-results-for-v0810)
        * [Bandit](#bandit-results-for-v0810)
        * [Coverage](#coverage-results-for-v0810)
        * [Flake8](#flake8-results-for-v0810)
        * [Mypy](#mypy-results-for-v0810)
        * [Pylint](#pylint-results-for-v0810)
        * [Regexploit](#regexploit-results-for-v0810)
        * [Ruff](#ruff-results-for-v0810)
        * [Semgrep](#semgrep-results-for-v0810)
        * [validate_playbooks](#validate_playbooks-results-for-v0810)
        * [validate_yaml](#validate_yaml-results-for-v0810)
        * [YAMLlint](#yamllint-results-for-v0810)

# v0.8.10

## Downloads for v0.8.10

### Source Code for v0.8.10

Source code tarballs are created by GitHub. The source code is also
available by checking out the git repository.

### Distro packages for v0.8.10

CMT v0.8.10 does not include distro packages. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with distro packages.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) (Debian 12+ all / Ubuntu 24.04+ all / Raspberry Pi OS arm64) | `fixme` |
| [fixme](https://fixme) (RHEL 8+ amd64) | `fixme` |
| [fixme](https://fixme) (SLES/openSUSE 15.6+ amd64) | `fixme` |
-->

## General Release Notes for v0.8.10

This is a tagged release of __Cluster Management Toolkit for Kubernetes__ (CMT).
It provides support for setting up Kubernetes clusters either using templates (recommended)
or step by step.

It also provides tools for managing the underlying hosts (and, optionally, hosts
that are not part of the cluster) using Ansible.

Finally it contains a Curses-based user interface (_cmu_) that provides an overview
of the cluster objects and their relations; for instance the user interface provides
links from the Pod view directly to its controller, config maps, logs, namespace,
secrets, etc.

## Urgent Upgrade Notes for v0.8.10

`cmt-install.py` did not work properly on some platforms in CMT v0.8.9; this has now been fixed.

## Deprecations in v0.8.10

* The `kiosk.sh` Kubernetes API was deprecated in CMT v0.8.8, and will be removed in v0.9.0.

## Changes by Component in v0.8.10

### Changes to _cmt_ in v0.8.10

N/A

### Changes to _cmtadm_ in v0.8.10

* Fixed logic bug when using `cmtadm create-cluster` that would cause `promptForPassword`
  to always be *false*.

### Changes to _cmtinv_ in v0.8.10

N/A

### Changes to _cmu_ in v0.8.10

* The owner references shortcut passed incorrect arguments to the itemgetter,
  thus failing to get correct values for the controller field.
* The statusbar in the lower screen has been abstracted a bit under the hood;
  it should behave more consistently in list- and info-views as a result.
  The `Cluster Overview` and container log view still uses the old behaviour.
* `cmu` will now squash empty lines by default in the container log.
  This behaviour is configurable (and can also be toggled runtime).
* `glibc-dns-testing:2.0.0` is now used instead of `jessie-dnsutils:1.7` as default DNS debug image.
* The container view now has a bit more functionality.
* Fix `patch_object()` to handle namespaces better.
* Add `create_resource()` to allow actions to create (simple) Kubernetes objects.
* A bug that caused log blocks to ignore the loglevel has been fixed.
* Tabbing to the next message with elevated severity now skips blocks.

### Changes to other files in v0.8.10

* `Namespace` info-view now includes age.
* `Node` list-view now includes number of pods.
* Internally, we no longer use a generator/processor combination.
  The generator is used for both purposes, thus a.) eliminating a lot of code, b.) removing some bugs.
* The value-mapper has been given some new superpowers, allowing it to compare values against
  the percentage of a reference value.
* Fix broken fallbacks in `cmt-install`; if a package has no fallback
  (such as would be the case with optional dependencies),
  we ended up adding the string representation of `None` to the list of fallbacks,
  which obviously failed to install.
* All block-based parser-rules have now been rewritten; they all use the same
  block scanner, from which the result is then passed on to one of the formatters;
  these are the same formatters used in viewers, so there should be fairly
  good availability of formats, and adding one benefits the other.
* `key_value_with_message()` now retains formatting even when the message is folded.
* `json()` now retains formatting even when the message is folded.
* Fixed a bug in `logparser.py` that caused the `iptables` parser-rule to miss out
  on the name of the program being executed.
* Add a generator for `address_with_port`; it should only ever be used on addresses
  that actually provide a port, because IPv6-addresses can end in `:<digits>` just like
  an address with port does, so there's room for misrendering.
* Fixed a bug in `logparser.py` that would lose parts of the message when folding key/value messages
  using the `key_value()` parser-rule.
* `expand_events()` now retains formatting even when the message is folded.
* The "Expand Newlines" option has been removed from the logparser;
  it was Work in Progress that never progressed, was rarely used,
  and caused a lot of special-cases in the code.
* The "Merge Starting Version" option has been removed from the logparser;
  while it was used in several places it caused more code complexity than benefits.
* Some progress has been made towards overriding severity on a per-key basis rather than per-message.
* The file-format for parser-files is now simplified; all parser-rules
  have unified options behaviour.
* `parsers/README.md` has gone through a massive update. It's now actually useful
  as documentation for someone who would like to write a parser-file;
  it documents all parser-rules, as well as their options.
* The test-cases for the logparser as well as the schema for parser-files have been
  adapted to the changes.
* Some formatter corner-cases have been fixed.
* `mdtable.py` now has an option to turn the bottom row bold, for use as a makeshift footer,
  since Markdown tables do not have footer support.
* `mdtable.py` now has an option to reformat Markdown tables; it will format it in a legible manner,
  remove superfluous padding, and align the columns.
* There's now a target that converts the output from make coverage to a Markdown table,
  to make it suitable for use in the changelog. We do this using the output
  from `python3-coverage report --format markdown` combined with `mdtable.py --reformat`.
* It is now no longer possible to use generators directly from view-files.
* There is now a generator and field-formatter for selectors.
* diffstat: 315 files changed, 11490 insertions(+), 7859 deletions(-)

### Notable view-file changes (changed API-files)

* aquasecurity.github.io.yaml (10 changed files)
* operators.coreos.com (5 changed files)
* yaml (5 changed files)

### Notable view-file changes (changed line count)

* views/ClusterPolicy.nvidia.com.yaml (191 changed lines)
* views/CatalogSource.operators.coreos.com.yaml (69 changed lines)
* views/InstallPlan.operators.coreos.com.yaml (59 changed lines)

### parser-file changes

10 parserfiles were added.

## Known Regressions in v0.8.10

No known regressions.

## Known Issues in v0.8.10

* The Markdown formatter doesn't handle brackets in mentions, such as `@dependabot[bot]`; this is an upstream
  issue in Pygments and has been reported as [Pygments Issue #3252](https://github.com/pygments/pygments/issues/3252).
* Due to the way `cmu` works the file-viewer needs a backing listview,
  so `Debug Logs` was picked for the purpose (since it's always available
  even when the cluster is unavailable (or `--disable-kubernetes` is used).
* Nested lists and lists with checkboxes in Markdown have some formatting issues.
* When changing views or reloading data the screen still looks a bit buggy;
  this is a long-standing issue, and is purely cosmetic.
* As of preparing this release the version of `pylint` packaged for Debian unstable is incompatible
  with the version of `python3-astroid` packaged for Debian unstable.
  As a workaround the version of `python3-astroid` in Debian testing has been used instead.

## Dependencies for v0.8.10

### Python

> [!NOTE]
> In most/all cases there are suitable distro packages for these dependencies in SUSE,
> but the package have the Python-version included in their names, so `cmt-install.py`
> currently does not handle these dependencies properly. Once we switch to providing
> proper distro packages instead this problem should go away.

| PIP Name       | Minimum Version | Note                                    |
| :------------- | :-------------- | :-------------------------------------- |
| ansible-runner | 2.1.4           | openSUSE/SLES/RHEL, unsupported distros |
| cryptography   |                 | openSUSE, unsupported distros           |
| jinja2         | 3.1.6           | openSUSE/SLES/RHEL, unsupported distros |
| natsort        | 8.0.2           | openSUSE/SLES/RHEL, unsupported distros |
| orjson         | 3.11.7          | openSUSE/SLES/RHEL, unsupported distros |
| paramiko       |                 | openSUSE/SLES/RHEL, unsupported distros |
| pygments       | 2.20.0          | OpenSUSE/SLES/RHEL, unsupported distros |
| PyYAML         | 6.0             | Unsupported distros                     |
| ruamel.yaml    | 0.17.21         | Unsupported distros [1]                 |
| ruyaml         | 0.91.0          | Unsupported distros [1]                 |
| setuptools     | 83.0.0          | openSUSE/SLES/RHEL, unsupported distros |
| ujson          | 5.13.0          | openSUSE/SLES/RHEL, unsupported distros |
| urllib3        | 2.7.0           | openSUSE/SLES, unsupported distros      |
| validators     | 0.28.3          | openSUSE/SLES/RHEL, unsupported distros |

**[1]**: Only one of `ruamel.yaml` and `ruyaml` is necessary.

### Distro Packages

| Package Name                  | Distro             |
| :---------------------------- | :----------------- |
| ansible                       | Debian/Ubuntu/SUSE |
| python3-ansible-runner        | Debian/Ubuntu      |
| python3-cryptography          | Debian/RHEL/Ubuntu |
| python3-jinja2                | Debian/Ubuntu      |
| python3-natsort               | Debian/Ubuntu      |
| python3-paramiko              | Debian/Ubuntu      |
| python3-pip                   | Debian/Ubuntu      |
| python3-pygments              | Debian/Ubuntu      |
| python3-pyyaml                | RHEL               |
| python3-ruyaml                | Debian/Ubuntu [2]  |
| python3-ruamel.yaml           | Debian/Ubuntu [2]  |
| python3-ruamel-yaml           | RHEL/SUSE          |
| python3-orjson                | Debian/Ubuntu      |
| python3-ujson                 | Debian/Ubuntu      |
| python3-urllib3               | Debian/Ubuntu/RHEL |
| python3-validators            | Debian/Ubuntu      |
| python3-yaml                  | Debian/Ubuntu      |
| sshpass                       | All                |

**[2]**: Only one of `ruamel.yaml` and `ruyaml` is necessary.

### Manual Installation or Unknown Distro Packages

| Software | Distro              |
| :------- | :------------------ |
| ansible  | Unsupported distros |
| sshpass  | Unsupported distros |

## Test Results for v0.8.10

Before release the code quality has been checked with _pylint_, _flake8_, _mypy_, and _ruff_.
The code has been checked for security issues using _bandit_, _regexploit_, and _semgrep_.
The _Ansible_ playbooks have been checked using _ansible-lint_.
YAML-files have been checked using _yamllint_ and validated against predefined schemas.
JSON-files have been checked using _jsonlint-php_.
Unit-test coverage has been measured using _python3-coverage_.
Additionally the repository is checked by _snyk_, _codeql_, and _dependabot_.

The results of these tests are as follows:

### Bandit Results for v0.8.10

Commandline: `bandit -c .bandit`.
Execute with `make bandit`.

Version: 1.9.4

Output:

```
Test results:
	No issues identified.

Code scanned:
	Total lines of code: 104800
	Total lines skipped (#nosec): 7

Run metrics:
	Total issues (by severity):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
	Total issues (by confidence):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
Files skipped (0):
```

### Coverage Results for v0.8.10

Commandline: `python3-coverage run --branch --append <file> && python3-coverage report --sort cover --precision 1`.

Execute with:

```
make coverage-clean
make coverage-all
make coverage-markdown
```

Version: 7.8.2

Output:

| File                                                 | Statements |  Missing | Branches | Partial |  Coverage |
| :--------------------------------------------------- | ---------: | -------: | -------: | ------: | --------: |
| clustermanagementtoolkit/cluster\_actions.py         |        226 |      178 |       74 |       3 |     19.0% |
| clustermanagementtoolkit/curses\_helper.py           |       2762 |     2015 |     1254 |      24 |     24.1% |
| clustermanagementtoolkit/networkio.py                |        395 |      289 |      188 |       3 |     25.2% |
| clustermanagementtoolkit/kubernetes\_helper.py       |       1654 |     1134 |      796 |      78 |     27.7% |
| clustermanagementtoolkit/infogetters.py              |       1802 |     1283 |     1108 |      32 |     27.9% |
| clustermanagementtoolkit/listgetters\_async.py       |        123 |       76 |       56 |       3 |     33.5% |
| clustermanagementtoolkit/listgetters.py              |       1230 |      780 |      686 |      17 |     34.8% |
| clustermanagementtoolkit/logparser.py                |       1772 |     1024 |      954 |      41 |     37.9% |
| clustermanagementtoolkit/checks.py                   |        620 |      326 |      246 |       1 |     44.9% |
| clustermanagementtoolkit/generators.py               |        828 |      403 |      446 |      39 |     49.3% |
| clustermanagementtoolkit/datagetters.py              |        272 |       85 |      142 |      13 |     67.1% |
| clustermanagementtoolkit/ansible\_helper.py          |        818 |      221 |      486 |      27 |     71.9% |
| clustermanagementtoolkit/cmtlib.py                   |        690 |      118 |      380 |      16 |     80.9% |
| clustermanagementtoolkit/cmtio\_yaml.py              |        111 |       16 |       32 |       5 |     83.9% |
| clustermanagementtoolkit/formatters.py               |        893 |      111 |      396 |      42 |     84.6% |
| clustermanagementtoolkit/cmtio.py                    |        426 |       45 |      226 |      20 |     88.2% |
| clustermanagementtoolkit/cni\_data.py                |         80 |        0 |       40 |       9 |     92.5% |
| clustermanagementtoolkit/cmtvalidators.py            |        337 |       18 |      212 |       8 |     93.4% |
| clustermanagementtoolkit/ansithemeprint.py           |        294 |       15 |      126 |       9 |     93.8% |
| clustermanagementtoolkit/itemgetters.py              |        575 |       26 |      328 |      23 |     94.1% |
| clustermanagementtoolkit/reexecutor.py               |         69 |        1 |       26 |       2 |     96.8% |
| clustermanagementtoolkit/objgetters.py               |         56 |        0 |       12 |       1 |     98.5% |
| clustermanagementtoolkit/commandparser.py            |        431 |        2 |      262 |       2 |     99.4% |
| clustermanagementtoolkit/cmttypes.py                 |        493 |        1 |      188 |       0 |     99.9% |
| clustermanagementtoolkit/about.py                    |         17 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/cmtlog.py                   |         78 |        0 |       40 |       0 |    100.0% |
| clustermanagementtoolkit/cmtpaths.py                 |         90 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/fieldgetters.py             |         67 |        0 |       30 |       0 |    100.0% |
| clustermanagementtoolkit/github\_tags.py             |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/helptexts.py                |         24 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/kubernetes\_resources.py    |          5 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/pvtypes.py                  |          3 |        0 |        0 |       0 |    100.0% |
| clustermanagementtoolkit/recommended\_permissions.py |         15 |        0 |        0 |       0 |    100.0% |
| **TOTAL**                                            |  **17259** | **8167** | **8734** | **418** | **50.3%** |

### Flake8 Results for v0.8.10

Commandline: `flake8 --max-line-length 100 --ignore F841,W503 --statistics`.
Execute with `make flake8`.

Version: 7.3.0

Output:

No output.

### mypy Results for v0.8.10

Commandline: `mypy --follow-imports silent --explicit-package-bases --ignore-missing --disallow-untyped-calls --disallow-untyped-defs --disallow-incomplete-defs --check-untyped-defs --disallow-untyped-decorators --warn-redundant-casts --warn-unused-ignores`.
Execute with `make mypy-markdown`.

Version: 2.1.0

| Source file                                         | Score                                                 |
| :-------------------------------------------------- | :---------------------------------------------------- |
| cmt.py                                              | Success: no issues found in 1 source file             |
| cmtadm.py                                           | Success: no issues found in 1 source file             |
| cmt-install.py                                      | Success: no issues found in 1 source file             |
| cmtinv.py                                           | Success: no issues found in 1 source file             |
| cmu.py                                              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/about.py                   | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/ansible_helper.py          | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/ansithemeprint.py          | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/checks.py                  | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cluster_actions.py         | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtio.py                   | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtio_yaml.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtlib.py                  | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtlog.py                  | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtpaths.py                | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmttypes.py                | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtvalidators.py           | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cni_data.py                | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/commandparser.py           | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/curses_helper.py           | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/datagetters.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/fieldgetters.py            | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/formatters.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/generators.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/github_tags.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/helptexts.py               | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/infogetters.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/itemgetters.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/kubernetes_helper.py       | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/kubernetes_resources.py    | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/listgetters.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/listgetters_async.py       | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/logparser.py               | **Found 29 errors in 1 file (checked 1 source file)** |
| clustermanagementtoolkit/networkio.py               | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/objgetters.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/pvtypes.py                 | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/recommended_permissions.py | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/reexecutor.py              | Success: no issues found in 1 source file             |

### Pylint Results for v0.8.10

Commandline: `pylint --py-version 3.11 --disable W0511, similarities --enable useless-suppression`.
Table generated with `make pylint-markdown`.

Version: 4.0.6

| Source file                                         |    Score |
| :-------------------------------------------------- | -------: |
| cmt.py                                              | 10.00/10 |
| cmtadm.py                                           | 10.00/10 |
| cmt-install.py                                      | 10.00/10 |
| cmtinv.py                                           | 10.00/10 |
| cmu.py                                              | 10.00/10 |
| clustermanagementtoolkit/about.py                   | 10.00/10 |
| clustermanagementtoolkit/ansible_helper.py          | 10.00/10 |
| clustermanagementtoolkit/ansithemeprint.py          | 10.00/10 |
| clustermanagementtoolkit/checks.py                  | 10.00/10 |
| clustermanagementtoolkit/cluster_actions.py         | 10.00/10 |
| clustermanagementtoolkit/cmtio.py                   | 10.00/10 |
| clustermanagementtoolkit/cmtio_yaml.py              | 10.00/10 |
| clustermanagementtoolkit/cmtlib.py                  | 10.00/10 |
| clustermanagementtoolkit/cmtlog.py                  | 10.00/10 |
| clustermanagementtoolkit/cmtpaths.py                | 10.00/10 |
| clustermanagementtoolkit/cmttypes.py                | 10.00/10 |
| clustermanagementtoolkit/cmtvalidators.py           | 10.00/10 |
| clustermanagementtoolkit/cni_data.py                | 10.00/10 |
| clustermanagementtoolkit/commandparser.py           | 10.00/10 |
| clustermanagementtoolkit/curses_helper.py           | 10.00/10 |
| clustermanagementtoolkit/datagetters.py             | 10.00/10 |
| clustermanagementtoolkit/fieldgetters.py            | 10.00/10 |
| clustermanagementtoolkit/formatters.py              | 10.00/10 |
| clustermanagementtoolkit/generators.py              | 10.00/10 |
| clustermanagementtoolkit/github_tags.py             | 10.00/10 |
| clustermanagementtoolkit/helptexts.py               | 10.00/10 |
| clustermanagementtoolkit/infogetters.py             | 10.00/10 |
| clustermanagementtoolkit/itemgetters.py             | 10.00/10 |
| clustermanagementtoolkit/kubernetes_helper.py       | 10.00/10 |
| clustermanagementtoolkit/kubernetes_resources.py    | 10.00/10 |
| clustermanagementtoolkit/listgetters.py             | 10.00/10 |
| clustermanagementtoolkit/listgetters_async.py       | 10.00/10 |
| clustermanagementtoolkit/logparser.py               | 10.00/10 |
| clustermanagementtoolkit/networkio.py               | 10.00/10 |
| clustermanagementtoolkit/objgetters.py              | 10.00/10 |
| clustermanagementtoolkit/pvtypes.py                 | 10.00/10 |
| clustermanagementtoolkit/recommended_permissions.py | 10.00/10 |
| clustermanagementtoolkit/reexecutor.py              | 10.00/10 |

### Regexploit Results for v0.8.10

Commandline: `regexploit`.
Execute with `make regexploit`.

Version: 1.0.0

Output:

```
Checking executables
Processed 102 regexes

Checking libraries
Processed 130 regexes
```

### Ruff Results for v0.8.10

Commandline: `ruff check --target-version py39`.
Execute with `make ruff`.

Version: 0.0.291

Output:

No Output.

### Semgrep Results for v0.8.10

Commandline: `semgrep scan --exclude-rule "generic.secrets.security.detected-generic-secret.detected-generic-secret.semgrep-legacy.30980" --exclude-rule "python.flask.security.xss.audit.direct-use-of-jinja2.direct-use-of-jinja2" --exclude "*.yaml" --exclude "*.j2" --exclude "*.json" --timeout=0 --no-git-ignore`.
Execute with `make semgrep`.

Version: 1.176.1

Output:

```
┌──────────────┐
│ Scan Summary │
└──────────────┘
✅ Scan completed successfully.
 • Findings: 0 (0 blocking)
 • Rules run: 1197
 • Targets scanned: 38
 • Parsed lines: ~100.0%
 • No ignore information available
Ran 1197 rules on 38 files: 0 findings.
```

### validate_playbooks Results for v0.8.10

Version: 26.4.0

Commandline: `ansible-lint`.
Execute with: `make validate_playbooks`.

```
Passed: 0 failure(s), 0 warning(s) in 58 files processed of 58 encountered. Last profile that met the validation criteria was 'production'.
```

### validate_yaml Results for v0.8.10

Commandline: `tests/validate_yaml`.
Execute with: `make validate_yaml`.

Output:

```
Summary:
     fail: 0
     skip: 6
  success: 1243
    total: 1249
```

### YAMLlint Results for v0.8.10

Commandline: `yamllint`.
Execute with `make yamllint`.

Version: 1.38.0

Output:

No output.

* [v0.8.9](#v089)
    * [Downloads](#downloads-for-v089)
        * [Source Code](#source-code-for-v089)
        * [Distro Packages](#distro-packages-for-v089)
    * [General Release Notes](#general-release-notes-for-v089)
    * [Urgent Upgrade Notes](#urgent-upgrade-notes-for-v089)
    * [Changes by Component](#changes-by-component-in-v089)
        * [Changes to _cmt_](#changes-to-cmt-in-v089)
        * [Changes to _cmtadm_](#changes-to-cmtadm-in-v089)
        * [Changes to _cmtinv_](#changes-to-cmtinv-in-v089)
        * [Changes to _cmu_](#changes-to-cmu-in-v089)
        * [Changes to other files](#changes-to-other-files-in-v089)
    * [Known Regressions](#known-regressions-in-v089)
    * [Dependencies](#dependencies-for-v089)
    * [Test Results](#test-results-for-v089)
        * [Bandit](#bandit-results-for-v089)
        * [Coverage](#coverage-results-for-v089)
        * [Flake8](#flake8-results-for-v089)
        * [Mypy](#mypy-results-for-v089)
        * [Pylint](#pylint-results-for-v089)
        * [Regexploit](#regexploit-results-for-v089)
        * [Ruff](#ruff-results-for-v089)
        * [Semgrep](#semgrep-results-for-v089)
        * [validate_playbooks](#validate_playbooks-results-for-v089)
        * [validate_yaml](#validate_yaml-results-for-v089)
        * [YAMLlint](#yamllint-results-for-v089)

# v0.8.9

## Downloads for v0.8.9

### Source Code for v0.8.9

Source code tarballs are created by GitHub. The source code is also
available by checking out the git repository.

### Distro packages for v0.8.9

CMT v0.8.9 does not include distro packages. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with distro packages.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) (Debian 12+ all / Ubuntu 24.04+ all / Raspberry Pi OS arm64) | `fixme` |
| [fixme](https://fixme) (RHEL 8+ amd64) | `fixme` |
| [fixme](https://fixme) (SLES/openSUSE 15.6+ amd64) | `fixme` |
-->

## General Release Notes for v0.8.9

This is a tagged release of __Cluster Management Toolkit for Kubernetes__ (CMT).
It provides support for setting up Kubernetes clusters either using templates (recommended)
or step by step.

It also provides tools for managing the underlying hosts (and, optionally, hosts
that are not part of the cluster) using Ansible.

Finally it contains a Curses-based user interface (_cmu_) that provides an overview
of the cluster objects and their relations; for instance the user interface provides
links from the Pod view directly to its controller, config maps, logs, namespace,
secrets, etc.

## Urgent Upgrade Notes for v0.8.9

N/A.

## Deprecations in v0.8.9

* The `kiosk.sh` Kubernetes API was deprecated in CMT v0.8.8, and will be removed in v0.9.0.

## Changes by Component in v0.8.9

### Changes to _cmt_ in v0.8.9

* `api-resources` now has a `--no-shortnames` flag that hides the shortnames when
  listing API-resources. This is useful since some resources have an interesting definition
  of what "short" means (yes, I'm looking at you, `Metal3RemediationTemplate`).

### Changes to _cmtadm_ in v0.8.9

N/A

### Changes to _cmtinv_ in v0.8.9

N/A

### Changes to _cmu_ in v0.8.9

* (Hopefully) fix the rather annoying flickering in the list view.
* An issue that could misrender block quotes and notices in Markdown has been fixed.
* Syntax highlighting for Rego has been added; support for it
  has also been added to the file-viewer.
* `dmesg` logs now show facility where possible.
* Doing a non-change of namespace will no longer do an update.
* An issue was fixed that caused line-lengths to be incorrect in the list-view when resizing.
* Resizing an info-view no longer causes the listpad to become empty until reloaded.
* Switching field configuration (Wide/Normal/Narrow/Custom) no longer triggers force update,
  and should thus not flicker.
* The left border is no longer briefly visible when borders are disabled.
  Note: this still seems to be an issue in the container log view.
* `resize_window()` always calls `resize_listpad()` now, hopefully solving some corner-cases.
* "Fields" is now no longer visible in the status bar if there's no listpad.
* The built-in CNI view has been removed. The relevant information was moved to the Cluster Overview instead.

### Changes to other files in v0.8.9

* When populating view-files, themes, and parser-files, we now use PyYAML instead of ruyaml / ruamel.yaml;
  PyYAML is *much* faster. Populating view-files is still very slow on complex setups (OpenShift, Rancher, etc.),
  but the speed-up is still very noticeable.
* secure_read_yaml_all() now supports the asynchronous flag.
* listgetter_dir() now supports logrotation patterns; i.e. even if you're filtering
  by suffix (yaml, for instance) it'll pick up `foo.yaml.0`, `foo.yaml.1`, etc.
* listgetter_path() can now create hierarchical lists,
  but for now only if the list is enumerated.
* Lists can now be defined as non-sortable; this means that the initial order cannot be changed;
  this combines nicely with hierarchical lists.
* orjson is now used (if available) when deserializing JSON;
  it performs better than ujson and json. ujson (if available) is still used
  for serialization though, since orjson lacks some formatting options.
* Don't force an update on a resize event; just refresh the window instead.
* The schema for parser-files has been made a lot stricter. This uncovered some issues,
  which have been fixed.
* The schema for view-files has also been fine-tuned a bit.
* A few listgetters and parser-rules have been eliminated.
* All data is now counted for ConfigMaps; binaryData was previously missing in the count.
* It seems that *kubectl* has issues with YAML-files that have a version prefix (`%YAML 1.1`,
  for instance). Add an option to `secure_write_yaml()` that allows for stripping the prefix.
  This is useful when we patch files and then apply them using *kubectl*.
* There is now an *extremely* experimental build-target that compiles CMT using **mypyc**.
  The result has *not* been tested properly, and is likely to be unstable.
* diffstat: 502 files changed, 17499 insertions(+), 8042 deletions(-)

### Notable view-file changes (changed API-files)

* aquasecurity.github.io.yaml (11 changed files)
* gateway.nginx.org (8 changed files)
* gateway.networking.k8s.io (8 changed files)
* status.gatekeeper.sh (7 changed files)
* kubeflow.org.yaml (7 changed files)
* crd.projectcalico.org (6 changed files)
* k8s.ovn.org (6 changed files)
* infrastructure.cluster.x-k8s.io.yaml (6 changed files)
* management.cattle.io (5 changed files)
* deviceplugin.intel.com (5 changed files)

### Notable view-file changes (changed line count)

* views/Alertmanager.monitoring.coreos.com.yaml (287 changed lines)
* views/MachineConfigPool.machineconfiguration.openshift.io.yaml (191 changed lines)
* views/Prometheus.monitoring.coreos.com.yaml (188 changed lines)
* views/BGPPeer.crd.projectcalico.org.yaml (178 changed lines)
* views/AdminNetworkPolicy.policy.networking.k8s.io.yaml (135 changed lines)
* views/MachineDeployment.cluster.x-k8s.io.yaml (105 changed lines)
* views/MachineHealthCheck.cluster.x-k8s.io.yaml (100 changed lines)
* views/BGPFilter.crd.projectcalico.org.yaml (97 changed lines)
* views/ClusterResourceSet.addons.cluster.x-k8s.io.yaml (80 changed lines)
* views/templates/MachineHealthCheck.machine.openshift.io.yaml.j2 (80 changed lines)
* views/variables/event_reasons.var (80 changed lines)
* views/templates/DaemonSet.apps.kruise.io.yaml.j2 (79 changed lines)
* views/templates/DaemonSet.apps.yaml.j2 (79 changed lines)
* views/templates/ServiceMonitor.monitoring.coreos.com.yaml.j2 (79 changed lines)
* views/templates/StatefulSet.apps.yaml.j2 (79 changed lines)
* views/templates/MachineSet.cluster.x-k8s.io.yaml.j2 (75 changed lines)
* views/AuthRequest.dex.coreos.com.yaml (72 changed lines)
* views/GatewayClass.gateway.networking.k8s.io.yaml (61 changed lines)
* views/templates/Ingress.networking.internal.knative.dev.yaml.j2 (60 changed lines)
* views/templates/Metric.autoscaling.internal.knative.dev.yaml.j2 (60 changed lines)
* views/templates/PodAutoscaler.autoscaling.internal.knative.dev.yaml.j2 (60 changed lines)
* views/templates/Route.serving.knative.dev.yaml.j2 (60 changed lines)
* views/templates/Configuration.serving.knative.dev.yaml.j2 (56 changed lines)
* views/templates/ServerlessService.networking.internal.knative.dev.yaml.j2 (56 changed lines)
* views/templates/EventType.eventing.knative.dev.yaml.j2 (54 changed lines)
* views/templates/VirtualMachineInstance.kubevirt.io.yaml.j2 (52 changed lines)
* views/templates/InMemoryChannel.messaging.knative.dev.yaml.j2 (50 changed lines)
* views/templates/SinkBinding.sources.knative.dev.yaml.j2 (50 changed lines)
* views/templates/Subscription.messaging.knative.dev.yaml.j2 (50 changed lines)

### parser-file changes

3 parserfiles were added.

## Known Regressions in v0.8.9

No known regressions.

## Known Issues in v0.8.9

* The Markdown formatter doesn't handle dashes and brackets in `@mentions`; this is an upstream
  issue in Pygments and has been reported as [Pygments Issue #3135](https://github.com/pygments/pygments/issues/3135).
* The Markdown formatter currently doesn't handle Bold Italics `***example***`; this is an upstream
  issue in Pygments and has been reported as [Pygments Issue #3067](https://github.com/pygments/pygments/issues/3067).
* Due to the way `cmu` works the file-viewer needs a backing listview,
  so `Debug Logs` was picked for the purpose (since it's always available
  even when the cluster is unavailable (or `--disable-kubernetes` is used).
* Nested lists and lists with checkboxes in Markdown have some formatting issues.
* When changing views or reloading data the screen still looks a bit buggy;
  this is a long-standing issue, and is purely cosmetic.

## Dependencies for v0.8.9

### Python

> [!NOTE]
> In most/all cases there are suitable distro packages for these dependencies in SUSE,
> but the package have the Python-version included in their names, so `cmt-install.py`
> currently does not handle these dependencies properly. Once we switch to providing
> proper distro packages instead this problem should go away.

| PIP Name       | Minimum Version | Note                                    |
| :------------- | :-------------- | :-------------------------------------- |
| ansible-runner | 2.1.4           | openSUSE/SLES/RHEL, unsupported distros |
| cryptography   |                 | openSUSE, unsupported distros           |
| jinja2         | 3.1.6           | openSUSE/SLES/RHEL, unsupported distros |
| natsort        | 8.0.2           | openSUSE/SLES/RHEL, unsupported distros |
| orjson         | 3.11.7          | openSUSE/SLES/RHEL, unsupported distros |
| paramiko       |                 | openSUSE/SLES/RHEL, unsupported distros |
| pygments       | 2.20.0          | OpenSUSE/SLES/RHEL, unsupported distros |
| PyYAML         | 6.0             | Unsupported distros                     |
| ruamel.yaml    | 0.17.21         | Unsupported distros [1]                 |
| ruyaml         | 0.91.0          | Unsupported distros [1]                 |
| setuptools     | 83.0.0          | openSUSE/SLES/RHEL, unsupported distros |
| ujson          | 5.13.0          | openSUSE/SLES/RHEL, unsupported distros |
| urllib3        | 2.7.0           | openSUSE/SLES, unsupported distros      |
| validators     | 0.28.3          | openSUSE/SLES/RHEL, unsupported distros |

**[1]**: Only one of `ruamel.yaml` and `ruyaml` is necessary.

### Distro Packages

| Package Name                  | Distro             |
| :---------------------------- | :----------------- |
| ansible                       | Debian/Ubuntu/SUSE |
| python3-ansible-runner        | Debian/Ubuntu      |
| python3-cryptography          | Debian/RHEL/Ubuntu |
| python3-jinja2                | Debian/Ubuntu      |
| python3-natsort               | Debian/Ubuntu      |
| python3-paramiko              | Debian/Ubuntu      |
| python3-pip                   | Debian/Ubuntu      |
| python3-pygments              | Debian/Ubuntu      |
| python3-pyyaml                | RHEL               |
| python3-ruyaml                | Debian/Ubuntu [2]  |
| python3-ruamel.yaml           | Debian/Ubuntu [2]  |
| python3-ruamel-yaml           | RHEL/SUSE          |
| python3-orjson                | Debian/Ubuntu      |
| python3-ujson                 | Debian/Ubuntu      |
| python3-urllib3               | Debian/Ubuntu/RHEL |
| python3-validators            | Debian/Ubuntu      |
| python3-yaml                  | Debian/Ubuntu      |
| sshpass                       | All                |

**[2]**: Only one of `ruamel.yaml` and `ruyaml` is necessary.

### Manual Installation or Unknown Distro Packages

| Software | Distro              |
| :------- | :------------------ |
| ansible  | Unsupported distros |
| sshpass  | Unsupported distros |

## Test Results for v0.8.9

Before release the code quality has been checked with _pylint_, _flake8_, _mypy_, and _ruff_.
The code has been checked for security issues using _bandit_, _regexploit_, and _semgrep_.
The _Ansible_ playbooks have been checked using _ansible-lint_.
YAML-files have been checked using _yamllint_ and validated against predefined schemas.
JSON-files have been checked using _jsonlint-php_.
Unit-test coverage has been measured using _python3-coverage_.
Additionally the repository is checked by _snyk_, _codeql_, and _dependabot_.

The results of these tests are as follows:

### Bandit Results for v0.8.9

Commandline: `bandit -c .bandit`.
Execute with `make bandit`.

Version: 1.9.4

Output:

```
Test results:
	No issues identified.

Code scanned:
	Total lines of code: 105529
	Total lines skipped (#nosec): 7

Run metrics:
	Total issues (by severity):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
	Total issues (by confidence):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
Files skipped (0):
```

### Coverage Results for v0.8.9

Commandline: `python3-coverage run --branch --append <file> && python3-coverage report --sort cover --precision 1`.

Execute with:

```
make coverage-clean
make coverage-all
```

Version: 7.8.2

Output:

```
Name                                                  Stmts   Miss Branch BrPart  Cover
---------------------------------------------------------------------------------------
clustermanagementtoolkit/cluster_actions.py             226    178     74      3  19.0%
clustermanagementtoolkit/infogetters.py                1767   1315   1082     22  24.5%
clustermanagementtoolkit/curses_helper.py              2708   1962   1220     24  24.6%
clustermanagementtoolkit/networkio.py                   395    289    188      3  25.2%
clustermanagementtoolkit/kubernetes_helper.py          1625   1104    788     77  28.2%
clustermanagementtoolkit/listgetters_async.py           118     75     52      2  31.2%
clustermanagementtoolkit/logparser.py                  2110   1360   1192     38  31.4%
clustermanagementtoolkit/listgetters.py                1230    780    686     17  34.8%
clustermanagementtoolkit/checks.py                      620    326    246      1  44.9%
clustermanagementtoolkit/datagetters.py                 272     85    142     13  67.1%
clustermanagementtoolkit/generators.py                  838    258    430     47  67.9%
clustermanagementtoolkit/ansible_helper.py              818    219    486     27  72.1%
clustermanagementtoolkit/cmtlib.py                      686    133    380     19  79.0%
clustermanagementtoolkit/ansithemeprint.py              294     53    126      5  80.0%
clustermanagementtoolkit/cmtio_yaml.py                  108     13     32      5  85.7%
clustermanagementtoolkit/cmtio.py                       426     45    226     20  88.2%
clustermanagementtoolkit/cni_data.py                     80      0     40      9  92.5%
clustermanagementtoolkit/formatters.py                  910     46    396     40  92.6%
clustermanagementtoolkit/cmtvalidators.py               337     18    212      8  93.4%
clustermanagementtoolkit/itemgetters.py                 565     25    320     20  94.5%
clustermanagementtoolkit/reexecutor.py                   69      1     26      2  96.8%
clustermanagementtoolkit/objgetters.py                   56      0     12      1  98.5%
clustermanagementtoolkit/commandparser.py               431      2    262      2  99.4%
clustermanagementtoolkit/cmttypes.py                    493      1    188      0  99.9%
clustermanagementtoolkit/about.py                        17      0      0      0 100.0%
clustermanagementtoolkit/cmtlog.py                       80      0     40      0 100.0%
clustermanagementtoolkit/cmtpaths.py                     90      0      0      0 100.0%
clustermanagementtoolkit/fieldgetters.py                 67      0     30      0 100.0%
clustermanagementtoolkit/github_tags.py                   3      0      0      0 100.0%
clustermanagementtoolkit/helptexts.py                    24      0      0      0 100.0%
clustermanagementtoolkit/kubernetes_resources.py          5      0      0      0 100.0%
clustermanagementtoolkit/pvtypes.py                       3      0      0      0 100.0%
clustermanagementtoolkit/recommended_permissions.py      15      0      0      0 100.0%
---------------------------------------------------------------------------------------
TOTAL                                                 17486   8288   8876    405  50.1%
```

### Flake8 Results for v0.8.9

Commandline: `flake8 --max-line-length 100 --ignore F841,W503 --statistics`.
Execute with `make flake8`.

Version: 7.3.0

Output:

No output.

### mypy Results for v0.8.9

Commandline: `mypy --follow-imports silent --explicit-package-bases --ignore-missing --disallow-untyped-calls --disallow-untyped-defs --disallow-incomplete-defs --check-untyped-defs --disallow-untyped-decorators --warn-redundant-casts --warn-unused-ignores`.
Execute with `make mypy-markdown`.

Version: 2.1.0

| Source file                                         | Score                                                 |
| :-------------------------------------------------- | :---------------------------------------------------- |
| cmt.py                                              | Success: no issues found in 1 source file             |
| cmtadm.py                                           | Success: no issues found in 1 source file             |
| cmt-install.py                                      | Success: no issues found in 1 source file             |
| cmtinv.py                                           | Success: no issues found in 1 source file             |
| cmu.py                                              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/about.py                   | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/ansible_helper.py          | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/ansithemeprint.py          | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/checks.py                  | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cluster_actions.py         | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtio.py                   | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtio_yaml.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtlib.py                  | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtlog.py                  | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtpaths.py                | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmttypes.py                | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtvalidators.py           | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cni_data.py                | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/commandparser.py           | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/curses_helper.py           | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/datagetters.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/fieldgetters.py            | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/formatters.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/generators.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/github_tags.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/helptexts.py               | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/infogetters.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/itemgetters.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/kubernetes_helper.py       | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/kubernetes_resources.py    | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/listgetters.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/listgetters_async.py       | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/logparser.py               | **Found 60 errors in 1 file (checked 1 source file)** |
| clustermanagementtoolkit/networkio.py               | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/objgetters.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/pvtypes.py                 | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/recommended_permissions.py | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/reexecutor.py              | Success: no issues found in 1 source file             |

### Pylint Results for v0.8.9

Commandline: `pylint --py-version 3.11 --disable W0511, similarities --enable useless-suppression`.
Table generated with `make pylint-markdown`.

Version: 4.0.6

| Source file                                         | Score    |
| :-------------------------------------------------- | -------: |
| cmt.py                                              | 10.00/10 |
| cmtadm.py                                           | 10.00/10 |
| cmt-install.py                                      | 10.00/10 |
| cmtinv.py                                           | 10.00/10 |
| cmu.py                                              | 10.00/10 |
| clustermanagementtoolkit/about.py                   | 10.00/10 |
| clustermanagementtoolkit/ansible_helper.py          | 10.00/10 |
| clustermanagementtoolkit/ansithemeprint.py          | 10.00/10 |
| clustermanagementtoolkit/checks.py                  | 10.00/10 |
| clustermanagementtoolkit/cluster_actions.py         | 10.00/10 |
| clustermanagementtoolkit/cmtio.py                   | 10.00/10 |
| clustermanagementtoolkit/cmtio_yaml.py              | 10.00/10 |
| clustermanagementtoolkit/cmtlib.py                  | 10.00/10 |
| clustermanagementtoolkit/cmtlog.py                  | 10.00/10 |
| clustermanagementtoolkit/cmtpaths.py                | 10.00/10 |
| clustermanagementtoolkit/cmttypes.py                | 10.00/10 |
| clustermanagementtoolkit/cmtvalidators.py           | 10.00/10 |
| clustermanagementtoolkit/cni_data.py                | 10.00/10 |
| clustermanagementtoolkit/commandparser.py           | 10.00/10 |
| clustermanagementtoolkit/curses_helper.py           | 10.00/10 |
| clustermanagementtoolkit/datagetters.py             | 10.00/10 |
| clustermanagementtoolkit/fieldgetters.py            | 10.00/10 |
| clustermanagementtoolkit/formatters.py              | 10.00/10 |
| clustermanagementtoolkit/generators.py              | 10.00/10 |
| clustermanagementtoolkit/github_tags.py             | 10.00/10 |
| clustermanagementtoolkit/helptexts.py               | 10.00/10 |
| clustermanagementtoolkit/infogetters.py             | 10.00/10 |
| clustermanagementtoolkit/itemgetters.py             | 10.00/10 |
| clustermanagementtoolkit/kubernetes_helper.py       | 10.00/10 |
| clustermanagementtoolkit/kubernetes_resources.py    | 10.00/10 |
| clustermanagementtoolkit/listgetters.py             | 10.00/10 |
| clustermanagementtoolkit/listgetters_async.py       | 10.00/10 |
| clustermanagementtoolkit/logparser.py               | 10.00/10 |
| clustermanagementtoolkit/networkio.py               | 10.00/10 |
| clustermanagementtoolkit/objgetters.py              | 10.00/10 |
| clustermanagementtoolkit/pvtypes.py                 | 10.00/10 |
| clustermanagementtoolkit/recommended_permissions.py | 10.00/10 |
| clustermanagementtoolkit/reexecutor.py              | 10.00/10 |

### Regexploit Results for v0.8.9

Commandline: `regexploit`.
Execute with `make regexploit`.

Version: 1.0.0

Output:

```
Checking executables
Processed 96 regexes

Checking libraries
Processed 144 regexes
```

### Ruff Results for v0.8.9

Commandline: `ruff check --target-version py39`.
Execute with `make ruff`.

Version: 0.0.291

Output:

No Output.

### Semgrep Results for v0.8.9

Commandline: `semgrep scan --exclude-rule "generic.secrets.security.detected-generic-secret.detected-generic-secret.semgrep-legacy.30980" --exclude-rule "python.flask.security.xss.audit.direct-use-of-jinja2.direct-use-of-jinja2" --exclude "*.yaml" --exclude "*.j2" --exclude "*.json" --timeout=0 --no-git-ignore`.
Execute with `make semgrep`.

Version: 1.173.0

Output:

```
┌──────────────┐
│ Scan Summary │
└──────────────┘
✅ Scan completed successfully.
 • Findings: 0 (0 blocking)
 • Rules run: 1197
 • Targets scanned: 38
 • Parsed lines: ~100.0%
 • No ignore information available
Ran 1197 rules on 38 files: 0 findings.
```

### validate_playbooks Results for v0.8.9

Version: 26.4.0

Commandline: `ansible-lint`.
Execute with: `make validate_playbooks`.

```
Passed: 0 failure(s), 0 warning(s) in 58 files processed of 58 encountered. Last profile that met the validation criteria was 'production'.
```

### validate_yaml Results for v0.8.9

Commandline: `tests/validate_yaml`.
Execute with: `make validate_yaml`.

Output:

```
Summary:
     fail: 0
     skip: 6
  success: 1227
    total: 1233
```

### YAMLlint Results for v0.8.9

Commandline: `yamllint`.
Execute with `make yamllint`.

Version: 1.38.0

Output:

No output.

* [v0.8.8](#v088)
    * [Downloads](#downloads-for-v088)
        * [Source Code](#source-code-for-v088)
        * [Distro Packages](#distro-packages-for-v088)
    * [General Release Notes](#general-release-notes-for-v088)
    * [Urgent Upgrade Notes](#urgent-upgrade-notes-for-v088)
    * [Changes by Component](#changes-by-component-in-v088)
        * [Changes to _cmt_](#changes-to-cmt-in-v088)
        * [Changes to _cmtadm_](#changes-to-cmtadm-in-v088)
        * [Changes to _cmtinv_](#changes-to-cmtinv-in-v088)
        * [Changes to _cmu_](#changes-to-cmu-in-v088)
        * [Changes to other files](#changes-to-other-files-in-v088)
    * [Known Regressions](#known-regressions-in-v088)
    * [Dependencies](#dependencies-for-v088)
    * [Test Results](#test-results-for-v088)
        * [Bandit](#bandit-results-for-v088)
        * [Coverage](#coverage-results-for-v088)
        * [Flake8](#flake8-results-for-v088)
        * [Mypy](#mypy-results-for-v088)
        * [Pylint](#pylint-results-for-v088)
        * [Regexploit](#regexploit-results-for-v088)
        * [Ruff](#ruff-results-for-v088)
        * [Semgrep](#semgrep-results-for-v088)
        * [validate_playbooks](#validate_playbooks-results-for-v088)
        * [validate_yaml](#validate_yaml-results-for-v088)
        * [YAMLlint](#yamllint-results-for-v088)

# v0.8.8

## Downloads for v0.8.8

### Source Code for v0.8.8

Source code tarballs are created by GitHub. The source code is also
available by checking out the git repository.

### Distro packages for v0.8.8

CMT v0.8.8 does not include distro packages. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with distro packages.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) (Debian 12+ all / Ubuntu 24.04+ all / Raspberry Pi OS arm64) | `fixme` |
| [fixme](https://fixme) (RHEL 8+ amd64) | `fixme` |
| [fixme](https://fixme) (SLES/openSUSE 15.6+ amd64) | `fixme` |
-->

## General Release Notes for v0.8.8

This is a tagged release of __Cluster Management Toolkit for Kubernetes__ (CMT).
It provides support for setting up Kubernetes clusters either using templates (recommended)
or step by step.

It also provides tools for managing the underlying hosts (and, optionally, hosts
that are not part of the cluster) using Ansible.

Finally it contains a Curses-based user interface (_cmu_) that provides an overview
of the cluster objects and their relations; for instance the user interface provides
links from the Pod view directly to its controller, config maps, logs, namespace,
secrets, etc.

## Urgent Upgrade Notes for v0.8.8

* The repository has been restructured; you will need to re-run `./cmt-install.py`.
* New commands and options were added to CMT v0.8.8; after installation
  you'll need to either reboot, open a new terminal, or logout/login to
  benefit from bash completion for those.

## Deprecations in v0.8.8

* The `kiosk.sh` Kubernetes API is now deprecated (the upstream project was archived 2 years ago),
  and will be removed in v0.9.0.

## Changes by Component in v0.8.8

### Changes to _cmt_ in v0.8.8

* The `--delete-local-data` option has been removed.

### Changes to _cmtadm_ in v0.8.8

* `cmtadm` now ensures that it's performing actions on the selected context.
* Improved error handling.

### Changes to _cmtinv_ in v0.8.8

* `cmtinv fping` now shows the count of successful/unreachable hosts.
* `cmtinv explain` now supports playbook aliases.

### Changes to _cmu_ in v0.8.8

* Syntax highlighting for Prometheus Query Language (PromQL), dmesg, Dockerfile,
  Common Expression Language (CEL), CSS, HTML, JavaScript, key/value, and Python
  has been added.
* There's now a built-in file-viewer. Currently supported formats:
  * `CEL (Common Expression Language)` (Note: Syntax highlighting requires Pygments 2.22+)
  * `Context and Unified Diff`
  * `CRT`
  * `CSS`
  * `dmesg`
  * `Dockerfile`
  * `HTML`
  * `INI`
  * `JavaScript`
  * `JSON`
  * `known_hosts`
  * `Markdown`
  * `NDJSON`
  * `PowerShell`
  * `PromQL (Prometheus Query Language)`
  * `Python`
  * `SH/BASH/ZSH (Shell Script)`
  * `Text`
  * `TOML`
  * `XHTML`
  * `XML`
  * `YAML`
* The Markdown viewer now renumbers lists when necessary.
* Dynamic logs (from systemctl) are no longer limited to 1 hour;
  the only limit is number of lines.
* It's now possible to quickly switch between All Namespaces ([Shift] + A),
  The Namespace of the selected resource (w), or as before Selecting a Namespace
  from the list of all Namespaces ([Shift] + N).
* The code for input has been refactored a bit to remove code duplication.
* `Cluster Overview` now supports multiple control planes.
* `Cluster Overview` now handles clusters without a control plane (virtualised clusters).
* `Cluster Overview` now calculates widths properly; the Event list no longer disappears
  if it becomes too wide.
* Searches in listpads now supports regular expressions.
  Additionally, the regex can be prefixed with `?` (negate match;
  will find any strings _not_ matching the regular expression) or `*` (case-insensitive
  search). The two options can be combined to do a negative, case-insensitive, search.
* Fixed an issue in logpads where embedded tabs could cause miscalculated line lengths.
* The Resource View now has a new command, *Focus Mode*, when viewing JSON/YAML.
  It filters out generated fields from Kubernetes resources, to make it easier
  to see the relevant parts of the resources.
* The `key_value` and `key_value_with_leading_message` logparser rules now formats
  the messages even if they're not unfolded.
* A special hack was introduced in the `key_value_with_leading_message` logparser
  rule to prevent unfolding of key-value messages starting with `FLAG:`.
* A special hack was introduced in the `key_value` and `key_value_with_leading_message`
  logparser rules that disables the rule on lines that end with a full stop.
  This rule was introduced because several informational log messages were found
  that happened to contain a "=" without being key-value messages.
* Mouse-support is now disabled by default.

### Changes to other files in v0.8.8

* `render_markdown` now enables GitHub tags by default. Testcases have been adjusted accordingly.
* `sntrup761x25519-sha512@openssh.com` (post-quantum version of ed25519) is now part of the permitted
  SSH KEX-algorithms.
* `identify_k8s_distro()` now supports more distros, and is hopefully slightly more reliable.
* The old Markdown formatter has now been removed.
* `get_api_resources` now uses `apidiscovery.k8s.io` v2 instead of v2beta1; newer clusters have dropped
  support for v2beta1 and `cmu` / `cmt` would thus experience a massive slowdown;
  we rather be a bit slower on older Kubernetes that we no longer fully support,
  rather than be slow on the versions we do support.
* `make checks` now checks whether any of the helptexts are too long to fit
  within a normal 80-character wide terminal window.
* `help | --help` now has an additional format option, short, that only shows
  the commands, not the arguments. This can be useful to quickly find the name of a command.
* `validate_yaml.py` now supports default values in schema-files.
* The schema-files have been made stricter.
* In total `780 files changed, 47657 insertions(+), 39618 deletions(-)`.

### view-file changes

* Roughly 70 new view-files have been added.
* A lot of the view-files are now generated from templates;
  this means that some duplicated shortcuts have been eliminated.

### parser-file changes

* Roughly 20 new view-files have been added.

## Known Regressions in v0.8.8

No known regressions.

## Known Issues in v0.8.8

* The Markdown formatter doesn't handle dashes in `@mentions`; this is an upstream
  issue in Pygments and has been reported as [Pygments Issue #3135](https://github.com/pygments/pygments/issues/3135).
* The Markdown formatter currently doesn't handle Bold Italics `***example***`; this is an upstream
  issue in Pygments and has been reported as [Pygments Issue #3067](https://github.com/pygments/pygments/issues/3067).
* Due to the way `cmu` works the file-viewer needs a backing listview,
  so `Debug Logs` was picked for the purpose (since it's always available
  even when the cluster is unavailable (or `--disable-kubernetes` is used).
* Nested lists and lists with checkboxes in Markdown have some formatting issues.

## Dependencies for v0.8.8

### Python

> [!NOTE]
> In most/all cases there are suitable distro packages for these dependencies in SUSE,
> but the package have the Python-version included in their names, so `cmt-install.py`
> currently does not handle these dependencies properly. Once we switch to providing
> proper distro packages instead this problem should go away.

| PIP Name       | Minimum Version | Note                                    |
| :------------- | :-------------- | :-------------------------------------- |
| ansible-runner | 2.1.4           | openSUSE/SLES/RHEL, unsupported distros |
| cryptography   |                 | openSUSE, unsupported distros           |
| jinja2         | 3.1.6           | openSUSE/SLES/RHEL, unsupported distros |
| natsort        | 8.0.2           | openSUSE/SLES/RHEL, unsupported distros |
| paramiko       |                 | openSUSE/SLES/RHEL, unsupported distros |
| pygments       | 2.20.0          | OpenSUSE/SLES/RHEL, unsupported distros |
| PyYAML         | 6.0             | Unsupported distros                     |
| ruamel.yaml    | 0.17.21         | Unsupported distros [1]                 |
| ruyaml         | 0.91.0          | Unsupported distros [1]                 |
| setuptools     | 83.0.0          | openSUSE/SLES/RHEL, unsupported distros |
| ujson          | 5.13.0          | openSUSE/SLES/RHEL, unsupported distros |
| urllib3        | 2.7.0           | openSUSE/SLES, unsupported distros      |
| validators     | 0.22.0          | openSUSE/SLES/RHEL, unsupported distros |

**[1]**: Only one of `ruamel.yaml` and `ruyaml` is necessary.

### Distro Packages

| Package Name                  | Distro             |
| :---------------------------- | :----------------- |
| ansible                       | Debian/Ubuntu/SUSE |
| python3-ansible-runner        | Debian/Ubuntu      |
| python3-cryptography          | Debian/RHEL/Ubuntu |
| python3-jinja2                | Debian/Ubuntu      |
| python3-natsort               | Debian/Ubuntu      |
| python3-paramiko              | Debian/Ubuntu      |
| python3-pip                   | Debian/Ubuntu      |
| python3-pygments              | Debian/Ubuntu      |
| python3-pyyaml                | RHEL               |
| python3-ruyaml                | Debian/Ubuntu [2]  |
| python3-ruamel.yaml           | Debian/Ubuntu [2]  |
| python3-ruamel-yaml           | RHEL/SUSE          |
| python3-ujson                 | Debian/Ubuntu      |
| python3-urllib3               | Debian/Ubuntu/RHEL |
| python3-validators            | Debian/Ubuntu      |
| python3-yaml                  | Debian/Ubuntu      |
| sshpass                       | All                |

**[2]**: Only one of `ruamel.yaml` and `ruyaml` is necessary.

### Manual Installation or Unknown Distro Packages

| Software | Distro              |
| :------- | :------------------ |
| ansible  | Unsupported distros |
| sshpass  | Unsupported distros |

## Test Results for v0.8.8

Before release the code quality has been checked with _pylint_, _flake8_, _mypy_, and _ruff_.
The code has been checked for security issues using _bandit_, _regexploit_, and _semgrep_.
The _Ansible_ playbooks have been checked using _ansible-lint_.
YAML-files have been checked using _yamllint_ and validated against predefined schemas.
Unit-test coverage has been measured using _python3-coverage_.

The results of these tests are as follows:

### Bandit Results for v0.8.8

Commandline: `bandit -c .bandit`.
Execute with `make bandit`.

Version: 1.7.10

Output:

```
Test results:
	No issues identified.

Code scanned:
	Total lines of code: 100850
	Total lines skipped (#nosec): 8

Run metrics:
	Total issues (by severity):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
	Total issues (by confidence):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
Files skipped (0):
```

### Coverage Results for v0.8.8

Commandline: `python3-coverage run --branch --append <file> && python3-coverage report --sort cover --precision 1`.

Execute with:

```
make coverage-clean
make coverage
make coverage-ansible
make coverage-cluster
```

Output:

```
Name                                                  Stmts   Miss Branch BrPart  Cover
---------------------------------------------------------------------------------------
clustermanagementtoolkit/cluster_actions.py             226    178     74      3  19.0%
clustermanagementtoolkit/logparser.py                  2120   1523   1202     37  24.0%
clustermanagementtoolkit/curses_helper.py              2696   1957   1222     22  24.4%
clustermanagementtoolkit/listgetters.py                1243    916    676     17  24.6%
clustermanagementtoolkit/infogetters.py                1746   1294   1064     22  24.8%
clustermanagementtoolkit/networkio.py                   395    289    188      3  25.2%
clustermanagementtoolkit/kubernetes_helper.py          1623   1103    786     74  28.2%
clustermanagementtoolkit/listgetters_async.py           118     75     52      2  31.2%
clustermanagementtoolkit/checks.py                      620    326    246      1  44.9%
clustermanagementtoolkit/generators.py                  761    379    392     34  47.4%
clustermanagementtoolkit/datagetters.py                 272     84    142     12  67.6%
clustermanagementtoolkit/cmtlib.py                      664    181    368     18  70.8%
clustermanagementtoolkit/ansible_helper.py              818    219    486     27  72.1%
clustermanagementtoolkit/ansithemeprint.py              289     54    122      6  79.1%
clustermanagementtoolkit/itemgetters.py                 556     62    314     23  86.8%
clustermanagementtoolkit/cmtio.py                       426     45    226     20  88.2%
clustermanagementtoolkit/cni_data.py                     80      1     40     10  90.8%
clustermanagementtoolkit/cmtio_yaml.py                   89      7     22      3  91.0%
clustermanagementtoolkit/cmtvalidators.py               336     18    212      8  93.4%
clustermanagementtoolkit/formatters.py                  899     33    396     48  93.7%
clustermanagementtoolkit/reexecutor.py                   72      2     28      3  95.0%
clustermanagementtoolkit/commandparser.py               434      8    262      5  98.1%
clustermanagementtoolkit/objgetters.py                   56      0     12      1  98.5%
clustermanagementtoolkit/cmttypes.py                    490      1    188      0  99.9%
clustermanagementtoolkit/about.py                        17      0      0      0 100.0%
clustermanagementtoolkit/cmtlog.py                       80      0     40      0 100.0%
clustermanagementtoolkit/cmtpaths.py                     90      0      0      0 100.0%
clustermanagementtoolkit/fieldgetters.py                 67      0     30      0 100.0%
clustermanagementtoolkit/github_tags.py                   3      0      0      0 100.0%
clustermanagementtoolkit/helptexts.py                    23      0      0      0 100.0%
clustermanagementtoolkit/kubernetes_resources.py          5      0      0      0 100.0%
clustermanagementtoolkit/pvtypes.py                       3      0      0      0 100.0%
clustermanagementtoolkit/recommended_permissions.py      15      0      0      0 100.0%
---------------------------------------------------------------------------------------
TOTAL                                                 17332   8755   8790    399  46.8%
```

### Flake8 Results for v0.8.8

Commandline: `flake8 --max-line-length 100 --ignore F841,W503 --statistics`.
Execute with `make flake8`.

Version: 7.3.0

Output:

No output.

### mypy Results for v0.8.8

Commandline: `mypy --follow-imports silent --explicit-package-bases --ignore-missing --disallow-untyped-calls --disallow-untyped-defs --disallow-incomplete-defs --check-untyped-defs --disallow-untyped-decorators --warn-redundant-casts --warn-unused-ignores`.
Execute with `make mypy-markdown`.

Version: 2.1.0

| Source file                                         | Score                                                 |
| :-------------------------------------------------- | :---------------------------------------------------- |
| cmt.py                                              | Success: no issues found in 1 source file             |
| cmtadm.py                                           | Success: no issues found in 1 source file             |
| cmt-install.py                                      | Success: no issues found in 1 source file             |
| cmtinv.py                                           | Success: no issues found in 1 source file             |
| cmu.py                                              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/about.py                   | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/ansible_helper.py          | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/ansithemeprint.py          | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/checks.py                  | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cluster_actions.py         | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtio.py                   | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtio_yaml.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtlib.py                  | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtlog.py                  | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtpaths.py                | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmttypes.py                | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtvalidators.py           | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cni_data.py                | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/commandparser.py           | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/curses_helper.py           | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/datagetters.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/fieldgetters.py            | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/formatters.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/generators.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/github_tags.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/helptexts.py               | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/infogetters.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/itemgetters.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/kubernetes_helper.py       | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/kubernetes_resources.py    | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/listgetters.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/listgetters_async.py       | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/logparser.py               | **Found 63 errors in 1 file (checked 1 source file)** |
| clustermanagementtoolkit/networkio.py               | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/objgetters.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/pvtypes.py                 | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/recommended_permissions.py | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/reexecutor.py              | Success: no issues found in 1 source file             |

### Pylint Results for v0.8.8

Commandline: `pylint --py-version 3.11 --disable W0511, similarities --enable useless-suppression`.
Table generated with `make pylint-markdown`.

Version: 4.0.6

| Source file                                         | Score    |
| :-------------------------------------------------- | -------: |
| cmt.py                                              | 10.00/10 |
| cmtadm.py                                           | 10.00/10 |
| cmt-install.py                                      | 10.00/10 |
| cmtinv.py                                           | 10.00/10 |
| cmu.py                                              | 10.00/10 |
| clustermanagementtoolkit/about.py                   | 10.00/10 |
| clustermanagementtoolkit/ansible_helper.py          | 10.00/10 |
| clustermanagementtoolkit/ansithemeprint.py          | 10.00/10 |
| clustermanagementtoolkit/checks.py                  | 10.00/10 |
| clustermanagementtoolkit/cluster_actions.py         | 10.00/10 |
| clustermanagementtoolkit/cmtio.py                   | 10.00/10 |
| clustermanagementtoolkit/cmtio_yaml.py              | 10.00/10 |
| clustermanagementtoolkit/cmtlib.py                  | 10.00/10 |
| clustermanagementtoolkit/cmtlog.py                  | 10.00/10 |
| clustermanagementtoolkit/cmtpaths.py                | 10.00/10 |
| clustermanagementtoolkit/cmttypes.py                | 10.00/10 |
| clustermanagementtoolkit/cmtvalidators.py           | 10.00/10 |
| clustermanagementtoolkit/cni_data.py                | 10.00/10 |
| clustermanagementtoolkit/commandparser.py           | 10.00/10 |
| clustermanagementtoolkit/curses_helper.py           | 10.00/10 |
| clustermanagementtoolkit/datagetters.py             | 10.00/10 |
| clustermanagementtoolkit/fieldgetters.py            | 10.00/10 |
| clustermanagementtoolkit/formatters.py              | 10.00/10 |
| clustermanagementtoolkit/generators.py              | 10.00/10 |
| clustermanagementtoolkit/github_tags.py             | 10.00/10 |
| clustermanagementtoolkit/helptexts.py               | 10.00/10 |
| clustermanagementtoolkit/infogetters.py             | 10.00/10 |
| clustermanagementtoolkit/itemgetters.py             | 10.00/10 |
| clustermanagementtoolkit/kubernetes_helper.py       | 10.00/10 |
| clustermanagementtoolkit/kubernetes_resources.py    | 10.00/10 |
| clustermanagementtoolkit/listgetters.py             | 10.00/10 |
| clustermanagementtoolkit/listgetters_async.py       | 10.00/10 |
| clustermanagementtoolkit/logparser.py               | 10.00/10 |
| clustermanagementtoolkit/networkio.py               | 10.00/10 |
| clustermanagementtoolkit/objgetters.py              | 10.00/10 |
| clustermanagementtoolkit/pvtypes.py                 | 10.00/10 |
| clustermanagementtoolkit/recommended_permissions.py | 10.00/10 |
| clustermanagementtoolkit/reexecutor.py              | 10.00/10 |

### Regexploit Results for v0.8.8

Commandline: `regexploit`.
Execute with `make regexploit`.

Version: 1.0.0

Output:

```
Checking executables
Processed 82 regexes

Checking libraries
Processed 149 regexes
```

### Ruff Results for v0.8.8

Commandline: `ruff check --target-version py39`.
Execute with `make ruff`.

Version: 0.0.291

Output:

No Output.

### Semgrep Results for v0.8.8

Commandline: `semgrep scan --exclude-rule "generic.secrets.security.detected-generic-secret.detected-generic-secret.semgrep-legacy.30980" --exclude-rule "python.flask.security.xss.audit.direct-use-of-jinja2.direct-use-of-jinja2" --exclude "*.yaml" --exclude "*.j2" --exclude "*.json" --timeout=0 --no-git-ignore`.
Execute with `make semgrep`.

Version: 1.170.0

Output:

```
┌──────────────┐
│ Scan Summary │
└──────────────┘
✅ Scan completed successfully.
 • Findings: 0 (0 blocking)
 • Rules run: 1197
 • Targets scanned: 42
 • Parsed lines: ~100.0%
 • No ignore information available
Ran 1197 rules on 42 files: 0 findings.
```

### validate_playbooks Results for v0.8.8

Version: 26.4.0

Commandline: `ansible-lint`.
Execute with: `make validate_playbooks`.

```
Passed: 0 failure(s), 0 warning(s) in 58 files processed of 58 encountered. Last profile that met the validation criteria was 'production'.
```

### validate_yaml Results for v0.8.8

Commandline: `tests/validate_yaml`.
Execute with: `make validate_yaml`.

Output:

```
Summary:
     fail: 0
     skip: 5
  success: 1177
    total: 1182
```

### YAMLlint Results for v0.8.8

Commandline: `yamllint`.
Execute with `make yamllint`.

Version: 1.38.0

Output:

No output.

---

* [v0.8.7](#v087)
    * [Downloads](#downloads-for-v087)
        * [Source Code](#source-code-for-v087)
        * [Distro Packages](#distro-packages-for-v087)
    * [General Release Notes](#general-release-notes-for-v087)
    * [Urgent Upgrade Notes](#urgent-upgrade-notes-for-v087)
    * [Changes by Component](#changes-by-component-in-v087)
        * [Changes to _cmt_](#changes-to-cmt-in-v087)
        * [Changes to _cmtadm_](#changes-to-cmtadm-in-v087)
        * [Changes to _cmtinv_](#changes-to-cmtinv-in-v087)
        * [Changes to _cmu_](#changes-to-cmu-in-v087)
        * [Changes to other files](#changes-to-other-files-in-v087)
    * [Known Regressions](#known-regressions-in-v087)
    * [Dependencies](#dependencies-for-v087)
    * [Test Results](#test-results-for-v087)
        * [Bandit](#bandit-results-for-v087)
        * [Coverage](#coverage-results-for-v087)
        * [Flake8](#flake8-results-for-v087)
        * [Mypy](#mypy-results-for-v087)
        * [Pylint](#pylint-results-for-v087)
        * [Regexploit](#regexploit-results-for-v087)
        * [Ruff](#ruff-results-for-v087)
        * [Semgrep](#semgrep-results-for-v087)
        * [validate_playbooks](#validate_playbooks-results-for-v087)
        * [validate_yaml](#validate_yaml-results-for-v087)
        * [YAMLlint](#yamllint-results-for-v087)

# v0.8.7

## Downloads for v0.8.7

### Source Code for v0.8.7

Source code tarballs are created by GitHub. The source code is also
available by checking out the git repository.

### Distro packages for v0.8.7

CMT v0.8.7 does not include distro packages. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with distro packages.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) (Debian 11+ all / Ubuntu 22.04+ all / Raspberry Pi OS arm64) | `fixme` |
| [fixme](https://fixme) (RHEL 9+ amd64) | `fixme` |
| [fixme](https://fixme) (SLES/openSUSE 15.4+ amd64) | `fixme` |
-->

## General Release Notes for v0.8.7

This is a tagged release of __Cluster Management Toolkit for Kubernetes__ (CMT).
It provides support for setting up Kubernetes clusters either using templates (recommended)
or step by step.

It also provides tools for managing the underlying hosts (and, optionally, hosts
that are not part of the cluster) using Ansible.

Finally it contains a Curses-based user interface (_cmu_) that provides an overview
of the cluster objects and their relations; for instance the user interface provides
links from the Pod view directly to its controller, config maps, logs, namespace,
secrets, etc.

## Urgent Upgrade Notes for v0.8.7

__CMT__ v0.8.7 no longer supports Debian 11 (Bullseye), Ubuntu 22.04 LTS (Jammy Jellyfish)
and any distro that does not provide Python 3.11 or newer.

Packages for upstream packages of Kubernetes older than v1.32 are signed
with a key that's no longer valid. Installation of new clusters are
thus only supported for v1.32+; likewise upgrading from clusters older than v1.32
will not work (except possibly from v1.31). When skipping versions it's recommended
to reinstall the cluster from scratch.

## Changes by Component in v0.8.7

### Changes to _cmt_ in v0.8.7

* _cmt_ now offers limited support for getting resources (currently the only
  supported outputs are JSON and YAML, both with syntax highlighting provided by Pygments).

### Changes to _cmtadm_ in v0.8.7

* Uninstallation of CNIs is now more resilient.
* The default key-type when creating an SSH-key is now __Ed25519__.
* The minimum supported Kubernetes version is now 1.32.
* `cmtadm audit` no longer fails if /etc/login.defs is missing.
* There's now a note explaining that _weave_ is no longer maintained upstream
  and thus not recommended for production use.

### Changes to _cmtinv_ in v0.8.7

* The minimum supported Kubernetes version is now 1.32.

### Changes to _cmu_ in v0.8.7

* Hopefully most bugs with artefacts remaining when closing windows
  or switching views have now been fixed.
* Several issues with borderless mode have been fixed.
* The clusteroverview now shows the control plane version.
* `action_execute_command()` is now more resilient if it receives
  incorrect input arguments.
* Fix a crash in multilog view.
* Fix a crash when exporting logs.
* Fix a potential crash when accessing `listgetter_args["label_selector"]`
* List Owner References is now a builtin shortcut for all info-views
  where it hasn't been overriden.
* View-files can now be individually reloaded. This is great during development,
  since reloading all view-files is potentially a very slow operation.
* Parser-files can now be reloaded.
* Shortcutting directly into Secret data is now possible.

### Changes to other files in v0.8.7

* _cmt-install_ now tries to keep the version of pip3 in sync with
* _cmt-install_ now installs pygments.
* The Version cache can now be updated from the Version Data view.
* bash-completion for file names had a typo in the command it used,
  and was thus non-functional. This has been fixed.
  the version of python3 used by the program.
* `FilePath().joinpath()` now disallows joining paths that starts
  with the path separator; this is necessary because PurePath
  does not handle such paths in a predictable manner.
* The default SSH key type has been changed from __ECDSA__ to __Ed25519__.
  We no longer need to bother about FIPS 140-2, nor do we care
  about backwards compatibility with appliances, etc.
* This change also adds __Ed25519__ to the strict ssh key set;
  most security researchers seem to agree that __Ed25519__ is as secure as,
  and probably more secure than, __ECDSA__.
* Fixed crash in `get_key_value_info()`; previously if passed an empty dict
  `get_key_value_info()` would crash.
* `get_list_fields()` can now format selectors.
* `patch_object()` is now slightly more flexible.
* `formatter_args` can now be overriden using cmt.yaml.
* `generator_hex()` now handles special strings.
* Searching or sorting a column with a non-basic type as values,
  such as tuples, no longer causes a crash. The new behaviour is still
  buggy since it doesn't sort such columns nor is searching *working*
  but at least it doesn't crash.
* Harvester and K8e are now detected as Kubernetes distros.
* Kubernetes object requests can now use set-based selector operations too.
* ConfigMap signatures are no longer hardcoded in `formatters.py`.
  Note: Secret signatures are still hardcoded; this should be fixed.
* When viewing ConfigMaps, as well as when using `view_yaml` and `view_json`,
  the following formats are now formatted using Pygments instead of poorly handcrafted lexers:
  * ASCII-armored texts (certs, keys, etc)
  * BASH and other shell scripts
  * INI-files
  * JSON
  * Markdown
  * NGINX
  * PowerShell
  * Python Tracebacks
  * TOML
  * XML
  * YAML
* The following file-formats have had their poorly handcrafted lexers
  replaced by probably equally poorly handcrafted Pygments-lexers:
  * known_hosts
  * Mosquitto
* Secrets are now using syntax-highlighting for some data-types.
* Several of the formatters now have better test coverage.
* Our handwritten, non-Pygments compatible, lexer for Markdown had a few bugfixes;
  it will be phased out in CMT v0.8.8.
* validate_yaml now checks for duplicate keyboard shortcuts.
* `when_filter()` can now filter other types than dicts.
* When using `multipath`, `listgetter_path()` can now handle other types than dicts.

> [!NOTE]
> The new Markdown renderer has, for understandable reasons,
> some limitations, including:

**Not supported and Unlikely to be**

* Anything that requires rendering that cannot be handled by a text console;
  such as images, equations, GitHub custom emojis, etc.
* Color tags.
* Section links.
* Old-style Markdown alerts.
* Auto-numbering of lists.
* Footnotes.
* Subscript and superscript; Unicode only includes a subset of the necessary characters.
  While we could add support for super- and subscripted digits it seems fairly pointless.
* Strike-through; curses does not support strike-through.

**Not supported, but on the TODO-list**

* Horizontal rulers.
* H5, H6.

**Not supported, but on the Needs further study-list**

* Center/right alignment in tables.
* Can formatting be used in anchors?
* Bold italic (Pygments is a limitation; best would be to submit a patch upstream).

**Partially supported but needs improvement**

* Alt-H1.
* Alt-H2.
* GitHub emojis and alerts will be enabled by default in v0.8.8.

### view-file changes

* 85 new view-files.
* 286 modified view-files.
* 10 delete view-files.

### parser-file changes

* 20 new parser-files.
* 57 modified parser-files.

## Known Regressions in v0.8.7

* The new Markdown renderer does not support specifying document start/end;
  this means that it cannot limit the output to the latest release for changelog files,
  for instance. This is purely aesthetic though.

## Known Issues in v0.8.7

* The Debian package for `python3-ansible-runner` (version `2.4.2+dfsg-1`)
  has a regression that prevents it from working properly.

## Dependencies for v0.8.7

### Python

> [!NOTE]
> In most/all cases there are suitable distro packages for these dependencies in SUSE,
> but the package have the Python-version included in their names, so `cmt-install`
> currently does not handle these dependencies properly. Once we switch to providing
> proper distro packages instead this problem should go away.

| PIP Name       | Minimum Version | Note                                    |
| :------------- | :-------------- | :-------------------------------------- |
| ansible-runner | 2.1.4           | openSUSE/SLES/RHEL, unsupported distros |
| cryptography   |                 | openSUSE, unsupported distros           |
| jinja2         | 3.1.6           | openSUSE/SLES/RHEL, unsupported distros |
| natsort        | 8.0.2           | openSUSE/SLES/RHEL, unsupported distros |
| paramiko       |                 | openSUSE/SLES/RHEL, unsupported distros |
| pygments       |                 | OpenSUSE/SLES/RHEL, unsupported distros |
| PyYAML         | 6.0             | Unsupported distros                     |
| ruamel.yaml    | 0.17.21         | Unsupported distros [1]                 |
| ruyaml         | 0.91.0          | Unsupported distros [1]                 |
| setuptools     | 78.1.1          | openSUSE/SLES/RHEL, unsupported distros |
| ujson          | 5.12.0          | openSUSE/SLES/RHEL, unsupported distros |
| urllib3        | 2.6.3           | openSUSE/SLES, unsupported distros      |
| validators     | 0.22.0          | openSUSE/SLES/RHEL, unsupported distros |

**[1]**: Only one of `ruamel.yaml` and `ruyaml` is necessary.

### Distro Packages

| Package Name                  | Distro             |
| :---------------------------- | :----------------- |
| ansible                       | Debian/Ubuntu/SUSE |
| python3-ansible-runner        | Debian/Ubuntu      |
| python3-cryptography          | Debian/RHEL/Ubuntu |
| python3-jinja2                | Debian/Ubuntu      |
| python3-natsort               | Debian/Ubuntu      |
| python3-paramiko              | Debian/Ubuntu      |
| python3-pip                   | Debian/Ubuntu      |
| python3-pygments              | Debian/Ubuntu      |
| python3-pyyaml                | RHEL               |
| python3-ruyaml                | Debian/Ubuntu [2]  |
| python3-ruamel.yaml           | Debian/Ubuntu [2]  |
| python3-ruamel-yaml           | RHEL/SUSE          |
| python3-ujson                 | Debian/Ubuntu      |
| python3-urllib3               | Debian/Ubuntu/RHEL |
| python3-validators            | Debian/Ubuntu      |
| python3-yaml                  | Debian/Ubuntu      |
| sshpass                       | All                |

**[2]**: Only one of `ruamel.yaml` and `ruyaml` is necessary.

### Manual Installation or Unknown Distro Packages

| Software | Distro              |
| :------- | :------------------ |
| ansible  | Unsupported distros |
| sshpass  | Unsupported distros |

## Test Results for v0.8.7

Before release the code quality has been checked with _pylint_, _flake8_, _mypy_, and _ruff_.
The code has been checked for security issues using _bandit_, _regexploit_, and _semgrep_.
The _Ansible_ playbooks have been checked using _ansible-lint_.
YAML-files have been checked using _yamllint_ and validated against predefined schemas.
Unit-test coverage has been measured using _python3-coverage_.

The results of these tests are as follows:

### Bandit Results for v0.8.7

Commandline: `bandit -c .bandit`.
Execute with `make bandit`.

Version: 1.7.10

Output:

```
Test results:
	No issues identified.

Code scanned:
	Total lines of code: 95154
	Total lines skipped (#nosec): 8

Run metrics:
	Total issues (by severity):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
	Total issues (by confidence):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
Files skipped (0):
```

### Coverage Results for v0.8.7

Commandline: `python3-coverage run --branch --append <file> && python3-coverage report --sort cover --precision 1`.

Execute with:

```
make coverage
make coverage-ansible
make coverage-cluster
```

Output:

```
Name                                                  Stmts   Miss Branch BrPart  Cover
---------------------------------------------------------------------------------------
clustermanagementtoolkit/listgetters.py                1257   1008    674     12  18.5%
clustermanagementtoolkit/cluster_actions.py             226    178     74      3  19.0%
clustermanagementtoolkit/curses_helper.py              2625   1897   1190     23  24.6%
clustermanagementtoolkit/logparser.py                  2034   1432   1120     35  25.4%
clustermanagementtoolkit/infogetters.py                1699   1253   1034     21  25.4%
clustermanagementtoolkit/networkio.py                   384    278    178      3  26.2%
clustermanagementtoolkit/kubernetes_helper.py          1619   1109    780     76  27.9%
clustermanagementtoolkit/listgetters_async.py           118     75     52      2  31.2%
clustermanagementtoolkit/checks.py                      622    326    246      1  45.0%
clustermanagementtoolkit/datagetters.py                 275    143    144     12  45.8%
clustermanagementtoolkit/generators.py                  761    377    388     28  47.2%
clustermanagementtoolkit/ansible_helper.py              818    219    486     27  72.1%
clustermanagementtoolkit/cmtlib.py                      617    152    338     14  73.4%
clustermanagementtoolkit/ansithemeprint.py              287     55    120      5  78.9%
clustermanagementtoolkit/formatters.py                  883    116    408     39  84.0%
clustermanagementtoolkit/cmtio.py                       426     45    226     20  88.2%
clustermanagementtoolkit/itemgetters.py                 522     53    288     21  88.4%
clustermanagementtoolkit/cni_data.py                     97      1     40     10  92.0%
clustermanagementtoolkit/fieldgetters.py                 79      1     48      6  94.5%
clustermanagementtoolkit/reexecutor.py                   72      2     28      3  95.0%
clustermanagementtoolkit/cmtvalidators.py               325     13    202      6  95.3%
clustermanagementtoolkit/cmtio_yaml.py                   68      1     16      1  97.6%
clustermanagementtoolkit/commandparser.py               448      1    254      2  99.6%
clustermanagementtoolkit/cmttypes.py                    494      1    192      0  99.9%
clustermanagementtoolkit/about.py                        17      0      0      0 100.0%
clustermanagementtoolkit/cmtlog.py                       80      0     40      0 100.0%
clustermanagementtoolkit/cmtpaths.py                     90      0      0      0 100.0%
clustermanagementtoolkit/github_tags.py                   3      0      0      0 100.0%
clustermanagementtoolkit/helptexts.py                    23      0      0      0 100.0%
clustermanagementtoolkit/kubernetes_resources.py          5      0      0      0 100.0%
clustermanagementtoolkit/objgetters.py                   56      0     12      0 100.0%
clustermanagementtoolkit/pvtypes.py                       1      0      0      0 100.0%
clustermanagementtoolkit/recommended_permissions.py      11      0      0      0 100.0%
---------------------------------------------------------------------------------------
TOTAL                                                 17042   8736   8578    370  46.2%
```

### Flake8 Results for v0.8.7

Commandline: `flake8 --max-line-length 100 --ignore F841,W503 --statistics`.
Execute with `make flake8`.

Version: 7.3.0

Output:

No output.

### mypy Results for v0.8.7

Commandline: `mypy --follow-imports silent --explicit-package-bases --ignore-missing --disallow-untyped-calls --disallow-untyped-defs --disallow-incomplete-defs --check-untyped-defs --disallow-untyped-decorators --warn-redundant-casts --warn-unused-ignores`.
Execute with `make mypy-markdown`.

Version: 1.19.1

| Source file                                         | Score                                                   |
| :-------------------------------------------------- | :------------------------------------------------------ |
| cmt                                                 | Success: no issues found in 1 source file               |
| cmtadm                                              | Success: no issues found in 1 source file               |
| cmt-install                                         | Success: no issues found in 1 source file               |
| cmtinv                                              | Success: no issues found in 1 source file               |
| cmu                                                 | **Found 60 errors in 1 files (checked 1 source file)**  |
| clustermanagementtoolkit/about.py                   | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/ansible_helper.py          | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/ansithemeprint.py          | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/checks.py                  | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cluster_actions.py         | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cmtio.py                   | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cmtio_yaml.py              | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cmtlib.py                  | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cmtlog.py                  | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cmtpaths.py                | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cmttypes.py                | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cmtvalidators.py           | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cni_data.py                | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/commandparser.py           | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/curses_helper.py           | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/datagetters.py             | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/fieldgetters.py            | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/formatters.py              | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/generators.py              | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/github_tags.py             | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/helptexts.py               | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/infogetters.py             | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/itemgetters.py             | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/kubernetes_helper.py       | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/kubernetes_resources.py    | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/listgetters.py             | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/listgetters_async.py       | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/logparser.py               | **Found 58 errors in 1 file (checked 1 source file)**   |
| clustermanagementtoolkit/networkio.py               | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/objgetters.py              | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/pvtypes.py                 | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/recommended_permissions.py | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/reexecutor.py              | Success: no issues found in 1 source file               |

> [!NOTE]
> These results have been manually de-duplicated. The errors in logparser.py were accounted for multiple times;
> this has been corrected.

### Pylint Results for v0.8.7

Commandline: `pylint --py-version 3.11 --disable W0511, similarities --enable useless-suppression`.
Table generated with `make pylint-markdown`.

Version: 4.0.5

| Source file                                         | Score    |
| :-------------------------------------------------- | -------: |
| cmt                                                 | 10.00/10 |
| cmtadm                                              | 10.00/10 |
| cmt-install                                         | 10.00/10 |
| cmtinv                                              | 10.00/10 |
| cmu                                                 | 10.00/10 |
| clustermanagementtoolkit/about.py                   | 10.00/10 |
| clustermanagementtoolkit/ansible_helper.py          | 10.00/10 |
| clustermanagementtoolkit/ansithemeprint.py          | 10.00/10 |
| clustermanagementtoolkit/checks.py                  | 10.00/10 |
| clustermanagementtoolkit/cluster_actions.py         | 10.00/10 |
| clustermanagementtoolkit/cmtio.py                   | 10.00/10 |
| clustermanagementtoolkit/cmtio_yaml.py              | 10.00/10 |
| clustermanagementtoolkit/cmtlib.py                  | 10.00/10 |
| clustermanagementtoolkit/cmtlog.py                  | 10.00/10 |
| clustermanagementtoolkit/cmtpaths.py                | 10.00/10 |
| clustermanagementtoolkit/cmttypes.py                | 10.00/10 |
| clustermanagementtoolkit/cmtvalidators.py           | 10.00/10 |
| clustermanagementtoolkit/cni_data.py                | 10.00/10 |
| clustermanagementtoolkit/commandparser.py           | 10.00/10 |
| clustermanagementtoolkit/curses_helper.py           | 10.00/10 |
| clustermanagementtoolkit/datagetters.py             | 10.00/10 |
| clustermanagementtoolkit/fieldgetters.py            | 10.00/10 |
| clustermanagementtoolkit/formatters.py              | 10.00/10 |
| clustermanagementtoolkit/generators.py              | 10.00/10 |
| clustermanagementtoolkit/github_tags.py             | 10.00/10 |
| clustermanagementtoolkit/helptexts.py               | 10.00/10 |
| clustermanagementtoolkit/infogetters.py             | 10.00/10 |
| clustermanagementtoolkit/itemgetters.py             | 10.00/10 |
| clustermanagementtoolkit/kubernetes_helper.py       | 10.00/10 |
| clustermanagementtoolkit/kubernetes_resources.py    | 10.00/10 |
| clustermanagementtoolkit/listgetters.py             | 10.00/10 |
| clustermanagementtoolkit/listgetters_async.py       | 10.00/10 |
| clustermanagementtoolkit/logparser.py               | 10.00/10 |
| clustermanagementtoolkit/networkio.py               | 10.00/10 |
| clustermanagementtoolkit/objgetters.py              | 10.00/10 |
| clustermanagementtoolkit/pvtypes.py                 | 10.00/10 |
| clustermanagementtoolkit/recommended_permissions.py | 10.00/10 |
| clustermanagementtoolkit/reexecutor.py              | 10.00/10 |

### Regexploit Results for v0.8.7

Commandline: `regexploit`.
Execute with `make regexploit`.

Version: 1.0.0

Output:

```
Checking executables
Processed 73 regexes

Checking libraries
Processed 149 regexes
```

### Ruff Results for v0.8.7

Commandline: `ruff check --target-version py39`.
Execute with `make ruff`.

Version: 0.0.291

Output:

No Output.

### Semgrep Results for v0.8.7

Commandline: `semgrep scan --exclude-rule "generic.secrets.security.detected-generic-secret.detected-generic-secret.semgrep-legacy.30980" --exclude-rule "python.flask.security.xss.audit.direct-use-of-jinja2.direct-use-of-jinja2" --exclude "*.yaml" --exclude "*.j2" --exclude "*.json" --timeout=0 --no-git-ignore`.
Execute with `make semgrep`.

Version: 1.156.0

Output:

```
┌──────────────┐
│ Scan Summary │
└──────────────┘
✅ Scan completed successfully.
 • Findings: 0 (0 blocking)
 • Rules run: 2814
 • Targets scanned: 0
 • Parsed lines: an unknown percentage
 • Scan skipped:
   ◦ Files matching .semgrepignore patterns: 37
 • For a detailed list of skipped files and lines, run semgrep with the --verbose flag
Ran 2814 rules on 0 files: 0 findings.
```

### validate_playbooks Results for v0.8.7

Version: 26.1.1

Commandline: `ansible-lint`.
Execute with: `make validate_playbooks`.

```
Passed: 0 failure(s), 0 warning(s) in 58 files processed of 58 encountered. Last profile that met the validation criteria was 'production'.
```

### validate_yaml Results for v0.8.7

Commandline: `tests/validate_yaml`.
Execute with: `make validate_yaml`.

Output:

```
Summary:
     fail: 0
     skip: 6
  success: 1082
    total: 1088
```

### YAMLlint Results for v0.8.7

Commandline: `yamllint`.
Execute with `make yamllint`.

Version: 1.37.1

Output:

No output.

---

* [v0.8.6](#v086)
    * [Downloads](#downloads-for-v086)
        * [Source Code](#source-code-for-v086)
        * [Distro Packages](#distro-packages-for-v086)
    * [General Release Notes](#general-release-notes-for-v086)
    * [Urgent Upgrade Notes](#urgent-upgrade-notes-for-v086)
    * [Changes by Component](#changes-by-component-in-v086)
        * [Changes to _cmt_](#changes-to-cmt-in-v086)
        * [Changes to _cmtadm_](#changes-to-cmtadm-in-v086)
        * [Changes to _cmtinv_](#changes-to-cmtinv-in-v086)
        * [Changes to _cmu_](#changes-to-cmu-in-v086)
        * [Changes to other files](#changes-to-other-files-in-v086)
    * [Known Regressions](#known-regressions-in-v086)
    * [Dependencies](#dependencies-for-v086)
    * [Test Results](#test-results-for-v086)
        * [Bandit](#bandit-results-for-v086)
        * [Coverage](#coverage-results-for-v086)
        * [Flake8](#flake8-results-for-v086)
        * [Mypy](#mypy-results-for-v086)
        * [Pylint](#pylint-results-for-v086)
        * [Regexploit](#regexploit-results-for-v086)
        * [Ruff](#ruff-results-for-v086)
        * [Semgrep](#semgrep-results-for-v086)
        * [validate_playbooks](#validate_playbooks-results-for-v086)
        * [validate_yaml](#validate_yaml-results-for-v086)
        * [YAMLlint](#yamllint-results-for-v086)

# v0.8.6

## Downloads for v0.8.6

### Source Code for v0.8.6

Source code tarballs are created by GitHub. The source code is also
available by checking out the git repository.

### Distro packages for v0.8.6

CMT v0.8.6 does not include distro packages. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with distro packages.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) (Debian 11+ amd64 / Ubuntu 22.04+) | `fixme` |
| [fixme](https://fixme) (RHEL 9+ amd64) | `fixme` |
| [fixme](https://fixme) (SLES/openSUSE 15.4+ amd64) | `fixme` |
-->

## General Release Notes for v0.8.6

This is a tagged release of __Cluster Management Toolkit for Kubernetes__ (CMT).
It provides support for setting up Kubernetes clusters either using templates (recommended)
or step by step.

It also provides tools for managing the underlying hosts (and, optionally, hosts
that are not part of the cluster) using Ansible.

Finally it contains a Curses-based user interface (`cmu`) that provides an overview
of the cluster objects and their relations; for instance the user interface provides
links from the Pod view directly to its controller, config maps, logs, namespace,
secrets, etc.

## Urgent Upgrade Notes for v0.8.6

This is the last release of __CMT__ with support for Debian 11 (Bullseye),
Ubuntu 22.04 LTS (Jammy Jellyfish), and Python 3.9. __CMT__ v0.8.7 will require
Python 3.11 or newer.

## Changes by Component in v0.8.6

### Changes to _cmt_ in v0.8.6

* Support JoinConfiguration API v1beta4.

### Changes to _cmtadm_ in v0.8.6

* CNI configuration patching is now done by modifying the YAML rather than
  by using `sed`. This should, in most cases, be more resilient.
* Upgrading `cilium` now works properly.
* There's now a command that allows for importing kubeconfig files.
* It is now possible to specify whether or not the cluster-name should
  be appended to the kubernetes-admin username in .kube/config.
* Extra arguments can now be supplied when installing helm charts.
* It's now possible to ignore errors when tearing down control planes;
  this allows tearing down clusters that are in such a poor state that
  the control plane does not respond at all.
* Handle RKE2 installation in a slightly more resilient manner.
* When tearing down a control plane the CNI will now be marked as `<none>`,
  to make future cluster creation work properly.
* When updating the version cache it's now possible to update only
  the distro cache or the upstream cache.

### Changes to _cmtinv_ in v0.8.6

* Added the `explain` command for playbooks; it explains the actions a playbook will perform.
  This only works if the playbook has been documented properly.
* It is now possible to refer to playbooks by an alias (and consequently to define aliases
  in the playbooks).
* `ping` now supports the `--verbose` flag.
* Added `fping` command.
* `cmtinv run` now supports the `--save-ansible-logs` flag.

### Changes to _cmu_ in v0.8.6

* The container status in the container log view now trims control characters.
* The clusteroverview has now been fixed not to overwrite the first line
  of the event pad.
* The log view now only outputs the logs from journalctl if non-interactive
  sudo is configured.
* There are now helptext entries for Toggle Ansible Groups and Select Namespace.

### Changes to other files in v0.8.6

* secure_read_yaml()/secure_read_yaml_all()/secure_write_yaml() now utilises
  `ryaml` / `ruaemel.yaml`, to allow for round-trip capable operations.
* `cmtlog.py` has now been reimplemented and allows for logging from both
  executables and libraries.
* Thanks to the new cmtlog we can now log a message and recover instead
  of exiting in some cases, and log a message and exit in others.
* Unknown kinds are now handled in a more resilient manner;
  earlier cmu would raise an exception if it encountered owner references
  for resources that it did not know about (possibly also in other places).
  Now it'll log a message about it and silently ignore the request.
* ClusterDeployment v1alpha5; support options.suffixAdmin and helm.extraArgs.
* `cmt-install` now installs ruamel.yaml (those who prefer ruyaml currently
  need to install it manually).
* Highlighting for many new event reasons has been added.
* When running checks/code-checks the versions of the used tools are now
  printed (when available).
* Add some more unit-tests.
* A new tool (`events_new_reasons`) can be used to check whether there are unknown
  event reasons in the logs, to facilitate adding highlighting for them.
* Fix version-check for RKE2.
* Add a version-check for Rancher.

### view-file changes

* 224 new view-files.
* 365 modified view-files.
* 9 deleted view-files.

### parser-file changes

* 76 new parser-files.
* 156 modified parser-files.
* 2 deleted parser-files.

## Known Regressions in v0.8.6

* `cmtadm setup-control-plane` may not be fully working; `cmtadm create-cluster` is now the recommended
  way to setup clusters, and `cmtadm setup-control-plane` will most likely be marked as deprecated
  during the next release cycle and eventually removed.

## Known Issues in v0.8.6

* The UI flickers until data has been populated; it can also flicker in certain other scenarios.
  The issue has not yet been root-caused.
* The version data view in the UI does not refresh the version data.
  The version data can be refreshed using `cmtadm cv`.

## Dependencies for v0.8.6

### Python

| PIP Name       | Minimum Version | Note                                    |
| :------------- | :-------------- | :-------------------------------------- |
| ansible-runner | 2.1.4           | openSUSE/SLES/RHEL, unsupported distros |
| cryptography   |                 | openSUSE, unsupported distros           |
| jinja2         | 3.1.6           | openSUSE/SLES/RHEL, unsupported distros |
| natsort        | 8.0.2           | openSUSE/SLES/RHEL, unsupported distros |
| paramiko       |                 | openSUSE/SLES/RHEL, unsupported distros |
| PyYAML         | 6.0             | Unsupported distros                     |
| ruamel.yaml    | 0.17.21         | Unsupported distros [1]                 |
| ruyaml         | 0.91.0          | Unsupported distros [1]                 |
| setuptools     | 78.1.1          | openSUSE/SLES/RHEL, unsupported distros |
| ujson          | 5.4.0           | openSUSE/SLES/RHEL, unsupported distros |
| urllib3        | 2.6.3           | openSUSE/SLES, unsupported distros      |
| validators     | 0.22.0          | openSUSE/SLES/RHEL, unsupported distros |

**[1]**: Only one of `ruamel.yaml` and `ruyaml` is necessary.

### Distro Packages

| Package Name           | Distro             |
| :--------------------- | :----------------- |
| ansible                | Debian/Ubuntu/SUSE |
| python3-ansible-runner | Debian/Ubuntu      |
| python3-cryptography   | Debian/RHEL/Ubuntu |
| python3-jinja2         | Debian/Ubuntu      |
| python3-natsort        | Debian/Ubuntu      |
| python3-paramiko       | Debian/Ubuntu      |
| python3-pip            | Debian/Ubuntu      |
| python3-pyyaml         | RHEL               |
| python3-ruyaml         | Debian/Ubuntu [1]  |
| python3-ruamel.yaml    | Debian/Ubuntu [1]  |
| python3-ruamel-yaml    | RHEL/SUSE          |
| python3-ujson          | Debian/Ubuntu      |
| python3-urllib3        | Debian/Ubuntu/RHEL |
| python3-validators     | Debian/Ubuntu      |
| python3-yaml           | Debian/Ubuntu      |
| sshpass                | All                |

**[1]**: Only one of `ruamel.yaml` and `ruyaml` is necessary.

### Manual Installation or Unknown Distro Packages

| Software | Distro              |
| :------- | :------------------ |
| ansible  | Unsupported distros |
| sshpass  | Unsupported distros |

## Test Results for v0.8.6

Before release the code quality has been checked with _pylint_, _flake8_, _mypy_, and _ruff_.
The code has been checked for security issues using _bandit_, _regexploit_, and _semgrep_.
The _Ansible_ playbooks have been checked using _ansible-lint_.
YAML-files have been checked using _yamllint_ and validated against predefined schemas.
Unit-test coverage has been measured using _python3-coverage_.

The results of these tests are as follows:

### Bandit Results for v0.8.6

Commandline: `bandit -c .bandit`.
Execute with `make bandit`.

Version: 1.7.10

Output:

```
[main]	INFO	profile include tests: B405,B311,B303,B410,B321,B317,B313,B316,B412,B411,B319,B314,B404,B315,B320,B403,B413,B312,B304,B306,B409,B308,B401,B402,B310,B302,B406,B324,B301,B305,B318,B407,B323,B408
[main]	INFO	profile exclude tests: B507,B101,B606,B106,B703,B107,B601,B103,B110,B105,B108,B702,B502,B104,B505,B112,B604,B503,B605,B504,B501,B701,B603,B609,B610,B602,B607,B611,B608,B506,B201,B102
[main]	INFO	cli include tests: None
[main]	INFO	cli exclude tests: None
[main]	INFO	using config: .bandit
[main]	INFO	running on Python 3.13.11
Working... ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ 100% 0:00:02
Run started:2026-01-27 15:16:17.101533

Test results:
	No issues identified.

Code scanned:
	Total lines of code: 88295
	Total lines skipped (#nosec): 8

Run metrics:
	Total issues (by severity):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
	Total issues (by confidence):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
Files skipped (0):
```

### Coverage Results for v0.8.6

Commandline: `python3-coverage run --branch --append <file> && python3-coverage report --sort cover --precision 1`.

Execute with:

```
make coverage
make coverage-ansible
make coverage-cluster
```

Output:

```
Name                                                  Stmts   Miss Branch BrPart  Cover
---------------------------------------------------------------------------------------
clustermanagementtoolkit/listgetters.py                1235    986    656     12  18.9%
clustermanagementtoolkit/cluster_actions.py             226    178     74      3  19.0%
clustermanagementtoolkit/curses_helper.py              2504   1877   1130     19  21.6%
clustermanagementtoolkit/logparser.py                  2059   1443   1122     34  25.7%
clustermanagementtoolkit/infogetters.py                1712   1252   1038     21  25.9%
clustermanagementtoolkit/networkio.py                   389    282    178      3  26.1%
clustermanagementtoolkit/kubernetes_helper.py          1625   1111    784     77  28.2%
clustermanagementtoolkit/listgetters_async.py           119     76     52      2  31.0%
clustermanagementtoolkit/checks.py                      637    342    250      1  44.0%
clustermanagementtoolkit/datagetters.py                 276    147    144     12  44.5%
clustermanagementtoolkit/generators.py                  759    375    386     28  47.3%
clustermanagementtoolkit/formatters.py                  819    359    430     38  53.6%
clustermanagementtoolkit/ansible_helper.py              823    221    486     27  72.0%
clustermanagementtoolkit/cmtlib.py                      597    134    340     20  75.5%
clustermanagementtoolkit/cmtio.py                       426     45    226     20  88.2%
clustermanagementtoolkit/itemgetters.py                 524     47    284     18  89.7%
clustermanagementtoolkit/cni_data.py                     96      1     40     10  91.9%
clustermanagementtoolkit/ansithemeprint.py              224     12     86      4  94.2%
clustermanagementtoolkit/reexecutor.py                   72      2     28      3  95.0%
clustermanagementtoolkit/cmtvalidators.py               337     11    210      5  96.3%
clustermanagementtoolkit/cmtio_yaml.py                   62      1     14      1  97.4%
clustermanagementtoolkit/fieldgetters.py                 74      0     44      3  97.5%
clustermanagementtoolkit/commandparser.py               448      1    254      2  99.6%
clustermanagementtoolkit/cmttypes.py                    492      1    190      0  99.9%
clustermanagementtoolkit/about.py                        17      0      0      0 100.0%
clustermanagementtoolkit/cmtlog.py                       80      0     40      0 100.0%
clustermanagementtoolkit/cmtpaths.py                     90      0      0      0 100.0%
clustermanagementtoolkit/helptexts.py                    24      0      0      0 100.0%
clustermanagementtoolkit/kubernetes_resources.py          5      0      0      0 100.0%
clustermanagementtoolkit/objgetters.py                   56      0     12      0 100.0%
clustermanagementtoolkit/pvtypes.py                       1      0      0      0 100.0%
clustermanagementtoolkit/recommended_permissions.py      11      0      0      0 100.0%
---------------------------------------------------------------------------------------
TOTAL                                                 16819   8904   8498    363  44.6%
```

### Flake8 Results for v0.8.6

Commandline: `flake8 --max-line-length 100 --ignore F841,W503 --statistics`.
Execute with `make flake8`.

Version: 7.3.0

Output:

No output.

### mypy Results for v0.8.6

Commandline: `mypy --follow-imports silent --explicit-package-bases --ignore-missing --disallow-untyped-calls --disallow-untyped-defs --disallow-incomplete-defs --check-untyped-defs --disallow-untyped-decorators --warn-redundant-casts --warn-unused-ignores`.
Execute with `make mypy-markdown`.

Version: 1.19.1

| Source file                                         | Score                                                   |
| :-------------------------------------------------- | :------------------------------------------------------ |
| cmt                                                 | Success: no issues found in 1 source file               |
| cmtadm                                              | Success: no issues found in 1 source file               |
| cmt-install                                         | Success: no issues found in 1 source file               |
| cmtinv                                              | Success: no issues found in 1 source file               |
| cmu                                                 | **Found 71 errors in 1 files (checked 1 source file)**  |
| clustermanagementtoolkit/about.py                   | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/ansible_helper.py          | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/ansithemeprint.py          | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/checks.py                  | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cluster_actions.py         | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cmtio.py                   | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cmtio_yaml.py              | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cmtlib.py                  | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cmtlog.py                  | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cmtpaths.py                | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cmttypes.py                | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cmtvalidators.py           | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/cni_data.py                | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/commandparser.py           | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/curses_helper.py           | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/datagetters.py             | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/fieldgetters.py            | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/formatters.py              | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/generators.py              | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/helptexts.py               | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/infogetters.py             | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/itemgetters.py             | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/kubernetes_helper.py       | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/kubernetes_resources.py    | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/listgetters.py             | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/listgetters_async.py       | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/logparser.py               | **Found 60 errors in 1 file (checked 1 source file)**   |
| clustermanagementtoolkit/networkio.py               | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/objgetters.py              | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/pvtypes.py                 | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/recommended_permissions.py | Success: no issues found in 1 source file               |
| clustermanagementtoolkit/reexecutor.py              | Success: no issues found in 1 source file               |

_Note:_ These results have been manually de-duplicated. The errors in logparser.py were accounted for multiple times;
this has been corrected.

### Pylint Results for v0.8.6

Commandline: `pylint --py-version 3.9 --disable W0511, similarities --enable useless-suppression`.
Table generated with `make pylint-markdown`.

Version: 4.0.4

| Source file                                         | Score    |
| :-------------------------------------------------- | -------: |
| cmt                                                 | 10.00/10 |
| cmtadm                                              | 10.00/10 |
| cmt-install                                         | 10.00/10 |
| cmtinv                                              | 10.00/10 |
| cmu                                                 | 10.00/10 |
| clustermanagementtoolkit/about.py                   | 10.00/10 |
| clustermanagementtoolkit/ansible_helper.py          | 10.00/10 |
| clustermanagementtoolkit/ansithemeprint.py          | 10.00/10 |
| clustermanagementtoolkit/checks.py                  | 10.00/10 |
| clustermanagementtoolkit/cluster_actions.py         | 10.00/10 |
| clustermanagementtoolkit/cmtio.py                   | 10.00/10 |
| clustermanagementtoolkit/cmtio_yaml.py              | 10.00/10 |
| clustermanagementtoolkit/cmtlib.py                  | 10.00/10 |
| clustermanagementtoolkit/cmtlog.py                  | 10.00/10 |
| clustermanagementtoolkit/cmtpaths.py                | 10.00/10 |
| clustermanagementtoolkit/cmttypes.py                | 10.00/10 |
| clustermanagementtoolkit/cmtvalidators.py           | 10.00/10 |
| clustermanagementtoolkit/cni_data.py                | 10.00/10 |
| clustermanagementtoolkit/commandparser.py           | 10.00/10 |
| clustermanagementtoolkit/curses_helper.py           | 10.00/10 |
| clustermanagementtoolkit/datagetters.py             | 10.00/10 |
| clustermanagementtoolkit/fieldgetters.py            | 10.00/10 |
| clustermanagementtoolkit/formatters.py              | 10.00/10 |
| clustermanagementtoolkit/generators.py              | 10.00/10 |
| clustermanagementtoolkit/helptexts.py               | 10.00/10 |
| clustermanagementtoolkit/infogetters.py             | 10.00/10 |
| clustermanagementtoolkit/itemgetters.py             | 10.00/10 |
| clustermanagementtoolkit/kubernetes_helper.py       | 10.00/10 |
| clustermanagementtoolkit/kubernetes_resources.py    | 10.00/10 |
| clustermanagementtoolkit/listgetters.py             | 10.00/10 |
| clustermanagementtoolkit/listgetters_async.py       | 10.00/10 |
| clustermanagementtoolkit/logparser.py               | 10.00/10 |
| clustermanagementtoolkit/networkio.py               | 10.00/10 |
| clustermanagementtoolkit/objgetters.py              | 10.00/10 |
| clustermanagementtoolkit/pvtypes.py                 | 10.00/10 |
| clustermanagementtoolkit/recommended_permissions.py | 10.00/10 |
| clustermanagementtoolkit/reexecutor.py              | 10.00/10 |

### Regexploit Results for v0.8.6

Commandline: `regexploit`.
Execute with `make regexploit`.

Version: 1.0.0

Output:

```
Checking executables
Processed 69 regexes

Checking libraries
Processed 148 regexes
```

### Ruff Results for v0.8.6

Commandline: `ruff check --target-version py39`.
Execute with `make ruff`.

Version: 0.0.291

Output:

```
File: cmt
File: cmtadm
File: cmt-install
File: cmtinv
File: cmu
File: clustermanagementtoolkit/about.py
File: clustermanagementtoolkit/ansible_helper.py
File: clustermanagementtoolkit/ansithemeprint.py
File: clustermanagementtoolkit/checks.py
File: clustermanagementtoolkit/cluster_actions.py
File: clustermanagementtoolkit/cmtio.py
File: clustermanagementtoolkit/cmtio_yaml.py
File: clustermanagementtoolkit/cmtlib.py
File: clustermanagementtoolkit/cmtlog.py
File: clustermanagementtoolkit/cmtpaths.py
File: clustermanagementtoolkit/cmttypes.py
File: clustermanagementtoolkit/cmtvalidators.py
File: clustermanagementtoolkit/cni_data.py
File: clustermanagementtoolkit/commandparser.py
File: clustermanagementtoolkit/curses_helper.py
File: clustermanagementtoolkit/datagetters.py
File: clustermanagementtoolkit/fieldgetters.py
File: clustermanagementtoolkit/formatters.py
File: clustermanagementtoolkit/generators.py
File: clustermanagementtoolkit/helptexts.py
File: clustermanagementtoolkit/infogetters.py
File: clustermanagementtoolkit/itemgetters.py
File: clustermanagementtoolkit/kubernetes_helper.py
File: clustermanagementtoolkit/kubernetes_resources.py
File: clustermanagementtoolkit/listgetters.py
File: clustermanagementtoolkit/listgetters_async.py
File: clustermanagementtoolkit/logparser.py
File: clustermanagementtoolkit/networkio.py
File: clustermanagementtoolkit/objgetters.py
File: clustermanagementtoolkit/pvtypes.py
File: clustermanagementtoolkit/recommended_permissions.py
File: clustermanagementtoolkit/reexecutor.py
```

### Semgrep Results for v0.8.6

Commandline: `semgrep scan --exclude-rule "generic.secrets.security.detected-generic-secret.detected-generic-secret.semgrep-legacy.30980" --exclude-rule "python.flask.security.xss.audit.direct-use-of-jinja2.direct-use-of-jinja2" --exclude "*.yaml" --exclude "*.j2" --exclude "*.json" --timeout=0 --no-git-ignore`.
Execute with `make semgrep`.

Version: 1.149.0

Output:

```
┌──────────────┐
│ Scan Summary │
└──────────────┘
✅ Scan completed successfully.
 • Findings: 0 (0 blocking)
 • Rules run: 2502
 • Targets scanned: 0
 • Parsed lines: an unknown percentage
 • Scan skipped: 
   ◦ Files matching .semgrepignore patterns: 36
 • For a detailed list of skipped files and lines, run semgrep with the --verbose flag
Ran 2502 rules on 0 files: 0 findings.
```

### validate_playbooks Results for v0.8.6

Commandline: `ansible-lint`.
Execute with: `make validate_playbooks`.

```
Passed: 0 failure(s), 0 warning(s) on 57 files. Last profile that met the validation criteria was 'production'.
```

### validate_yaml Results for v0.8.6

Commandline: `tests/validate_yaml`.
Execute with: `make validate_yaml`.

Output:

```
Summary:
     fail: 0
     skip: 4
  success: 953
    total: 957
```

### YAMLlint Results for v0.8.6

Commandline: `yamllint`.
Execute with `make yamllint`.

Version: 1.37.1

Output:

No output.

---

* [v0.8.5](#v085)
    * [Downloads](#downloads-for-v085)
        * [Source Code](#source-code-for-v085)
        * [Distro Packages](#distro-packages-for-v085)
    * [General Release Notes](#general-release-notes-for-v085)
    * [Urgent Upgrade Notes](#urgent-upgrade-notes-for-v085)
    * [Changes by Component](#changes-by-component-in-v085)
        * [Changes to _cmt_](#changes-to-cmt-in-v085)
        * [Changes to _cmtadm_](#changes-to-cmtadm-in-v085)
        * [Changes to _cmtinv_](#changes-to-cmtinv-in-v085)
        * [Changes to _cmu_](#changes-to-cmu-in-v085)
        * [Changes to other files](#changes-to-other-files-in-v085)
    * [Fixed Issues](#fixed-issues-in-v085)
    * [Known Regressions](#known-regressions-in-v085)
    * [Dependencies](#dependencies-for-v085)
    * [Test Results](#test-results-for-v085)
        * [Bandit](#bandit-results-for-v085)
        * [Coverage](#coverage-results-for-v085)
        * [Flake8](#flake8-results-for-v085)
        * [Mypy](#mypy-results-for-v085)
        * [Pylint](#pylint-results-for-v085)
        * [Regexploit](#regexploit-results-for-v085)
        * [Ruff](#ruff-results-for-v085)
        * [Semgrep](#semgrep-results-for-v085)
        * [validate_playbooks](#validate_playbooks-results-for-v085)
        * [validate_yaml](#validate_yaml-results-for-v085)
        * [YAMLlint](#yamllint-results-for-v085)

# v0.8.5

## Downloads for v0.8.5

### Source Code for v0.8.5

Source code tarballs are created by GitHub. The source code is also
available by checking out the git repository.

### Distro packages for v0.8.5

CMT v0.8.5 does not include distro packages. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with distro packages.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) (Debian 11+ amd64 / Ubuntu 22.04+) | `fixme` |
| [fixme](https://fixme) (RHEL 9+ amd64) | `fixme` |
| [fixme](https://fixme) (SLES/openSUSE 15.4+ amd64) | `fixme` |
-->

## General Release Notes for v0.8.5

This is a tagged release of __Cluster Management Toolkit for Kubernetes__ (CMT).
It provides support for setting up Kubernetes clusters either using templates (recommended)
or step by step.

It also provides tools for managing the underlying hosts (and, optionally, hosts
that are not part of the cluster) using Ansible.

Finally it contains a Curses-based user interface (`cmu`) that provides an overview
of the cluster objects and their relations; for instance the user interface provides
links from the Pod view directly to its controller, config maps, logs, namespace,
secrets, etc.

## Urgent Upgrade Notes for v0.8.5

N/A.

## Changes by Component in v0.8.5

### Changes to _cmt_ in v0.8.5

* Fixed a bug in `cmt add-nodes` that caused _cmt_ to fail when reading CA certs.

### Changes to _cmtadm_ in v0.8.5

* `cmtadm import-cluster` now supports the `--save-ansible-logs` option.
* `cmtadm import-cluster` now supports the `--verbose` option.
* `cmtadm upgrade-control-plane` now supports the `--ignore-feature-gates` option.
* `cmtadm upgrade-control-plane` now checks whether feature gates have been altered,
  and refuses to upgrade the cluster if this is the case.
* `cmtadm` now uses `kubeadm.k8s.io/v1beta4` API-version when installing or upgrading to
  _Kubernetes v1.31_.
* Installation of _Kubernetes v1.27_ or older is no longer supported;
  the upstream signing key for older repositories have expired. Rather than wait
  for upstream to fix this we deprecate installation of older versions instead;
  while we still support administrating v1.27-based clusters, new installations
  should generally use more recent versions.

### Changes to _cmtinv_ in v0.8.5

No changes.

### Changes to _cmu_ in v0.8.5

* `cmu` now has the shortcut `^` in info-views, to go up to the parent view.
  This differs from `[ESC]` in that it always goes to the parent view, not to the
  originating view; this difference is significant when arriving to the info-view
  via a shortcut from another infoview.  Note that `^` is a "dead" key on many
  keyboards, so you may need to press the key twice.
* 174 view-files were added.
* The Pod info-view now has shortcuts to show resources used by the Pod, volume mounts, volumes,
  and topology constraints. It also shows the preemption policy.
* View-files for the new DRA API has been added.
* Other notable view-file changes and additions include _kueue_, _kruise_, _kubeflow_, _volcano_, _rancher_, and _longhorn_.
* 37 parser-files were added.

### Changes to other files in v0.8.5

* _CMT_ can now be installed to, and run from, the system path.
* `cmt-install` now installs _python3-jinja2_.
* Rudimentary support for building views using templates has been added; so far it's only used for `Events*.yaml`.
* A new tool, `mdtable.py` has been added, that creates simple Markdown tables from CSV data.
  It's now used by the `mypy-markdown` and `pylint-markdown` Make targets.
* A lot of code has been refactored, documented, or otherwise improved.
  In total `1049 files changed, 80367 insertions(+), 29002 deletions(-)`.

### Notable view-file changes (by API-files)

* operator.openshift.io (18 changed files)
* management.cattle.io (17 changed files)
* apps.kruise.io (17 changed files)
* aquasecurity.github.io (17 changed files)
* traefik.io (13 changed files)
* kubeflow.org (12 changed files)
* crd.antrea.io (9 changed files)
* longhorn.io (9 changed files)
* traefik.containo.us (9 changed files)
* config.openshift.io (8 changed files)
* kueue.x-k8s.io (8 changed files)
* infrastructure.cluster.x-k8s.io (8 changed files)
* fleet.cattle.io (7 changed files)
* resource.k8s.io (7 changed files)
* storage.loft.sh (6 changed files)
* kyverno.io (6 changed files)
* metallb.io (6 changed files)
* gateway.networking.k8s.io (6 changed files)
* serving.kserve.io (6 changed files)
* monitoring.coreos.com (5 changed files)
* argoproj.io (5 changed files)
* storage.k8s.io (5 changed files)
* cluster.x-k8s.io (5 changed files)
* networking.k8s.io (5 changed files)
* serving.knative.dev (5 changed files)
* apps (5 changed files)
* deviceplugin.intel.com (5 changed files)
* crd.projectcalico.org (5 changed files)
* kargo.akuity.io (5 changed files)
* getambassador.io (5 changed files)
* image.openshift.io (5 changed files)

### Notable view-file changes (by line count)

* views/Event.events.k8s.io.yaml (1591 changed lines)
* views/Event.yaml (1590 changed lines)
* views/SecurityContextConstraints.security.openshift.io.yaml (240 changed lines)
* views/ScaledJob.keda.sh.yaml (218 changed lines)
* views/ClusterPolicy.nvidia.com.yaml (208 changed lines)
* views/MPIJob.kubeflow.org.yaml (177 changed lines)
* views/ScaledObject.keda.sh.yaml (174 changed lines)
* views/Workflow.argoproj.io.yaml (174 changed lines)
* views/Telemetry.telemetry.istio.io.yaml (140 changed lines)
* views/ClusterQueue.kueue.x-k8s.io.yaml (120 changed lines)
* views/ClusterNetworkPolicy.crd.antrea.io.yaml (114 changed lines)
* views/Pod.yaml (114 changed lines)
* views/ImageStream.image.openshift.io.yaml (111 changed lines)
* views/ConsolePlugin.console.openshift.io.yaml (105 changed lines)
* views/__VersionData.yaml (105 changed lines)
* views/Workload.kueue.x-k8s.io.yaml (104 changed lines)
* views/MachineHealthCheck.cluster.x-k8s.io.yaml (101 changed lines)
* views/ResourceClaim.resource.k8s.io.yaml (100 changed lines)
* views/ServiceMonitor.monitoring.coreos.com.yaml (98 changed lines)
* views/Image.image.openshift.io.yaml (88 changed lines)
* views/VirtualMachine.kubevirt.io.yaml (82 changed lines)
* views/CompositeController.metacontroller.k8s.io.yaml (78 changed lines)
* views/LocalQueue.kueue.x-k8s.io.yaml (77 changed lines)
* views/Service.yaml (75 changed lines)
* views/RequestAuthentication.security.istio.io.yaml (67 changed lines)
* views/CachedImage.kuik.enix.io.yaml (64 changed lines)
* views/RayCluster.ray.io.yaml (61 changed lines)
* views/SigningKey.dex.coreos.com.yaml (56 changed lines)
* views/CSIStorageCapacity.storage.k8s.io.yaml (53 changed lines)
* views/PersistentVolumeClaim.yaml (52 changed lines)
* views/Challenge.acme.cert-manager.io.yaml (50 changed lines)

### parser-file changes

38 parserfiles were added.

## Fixed Issues in v0.8.5

* _cmtadm_ fixes several issues with upgrading to _Kubernetes 1.31_.

## Known Regressions in v0.8.5

* `cmtadm setup-control-plane` may not be fully working; `cmtadm create-cluster` is now the recommended
  way to setup clusters, and long-term plans is to deprecate and eventually remove `cmtadm setup-control-plane`.

## Known Issues in v0.8.5

* The UI flickers until data has been populated; it can also flicker in certain other scenarios.
* The version data view in the UI does not refresh the version data.
  The version data can be refreshed using `cmtadm cv`.

## Dependencies for v0.8.5

### Python

| PIP Name       | Minimum Version | Note                                    |
| :------------- | :-------------- | :-------------------------------------- |
| ansible-runner | 2.1.4           | openSUSE/SLES/RHEL, unsupported distros |
| cryptography   |                 | openSUSE, unsupported distros           |
| jinja2         | 3.1.5           | openSUSE/SLES/RHEL, unsupported distros |
| natsort        | 8.0.2           | openSUSE/SLES/RHEL, unsupported distros |
| paramiko       |                 | openSUSE/SLES/RHEL, unsupported distros |
| PyYAML         | 6.0             | Unsupported distros                     |
| setuptools     | 70.0.0          | openSUSE/SLES/RHEL, unsupported distros |
| ujson          | 5.4.0           | openSUSE/SLES/RHEL, unsupported distros |
| urllib3        | 1.26.19         | openSUSE/SLES, unsupported distros      |
| validators     | 0.22.0          | openSUSE/SLES/RHEL, unsupported distros |

### Distro Packages

| Package Name           | Distro             |
| :--------------------- | :----------------- |
| ansible                | Debian/Ubuntu/SUSE |
| python3-ansible-runner | Debian/Ubuntu      |
| python3-cryptography   | Debian/RHEL/Ubuntu |
| python3-jinja2         | Debian/Ubuntu      |
| python3-natsort        | Debian/Ubuntu      |
| python3-paramiko       | Debian/Ubuntu      |
| python3-pip            | Debian/Ubuntu      |
| python3-pyyaml         | RHEL               |
| python3-ujson          | Debian/Ubuntu      |
| python3-urllib3        | Debian/Ubuntu/RHEL |
| python3-validators     | Debian/Ubuntu      |
| python3-yaml           | Debian/Ubuntu      |
| sshpass                | All                |

### Manual Installation or Unknown Distro Packages

| Software | Distro              |
| :------- | :------------------ |
| ansible  | Unsupported distros |
| sshpass  | Unsupported distros |

## Test Results for v0.8.5

Before release the code quality has been checked with _pylint_, _flake8_, _mypy_, and _ruff_.
The code has been checked for security issues using _bandit_, _regexploit_, and _semgrep_.
The _Ansible_ playbooks have been checked using _ansible-lint_.
YAML-files have been checked using _yamllint_ and validated against predefined schemas.
Unit-test coverage has been measured using _python3-coverage_.

The results of these tests are as follows:

### Bandit Results for v0.8.5

Commandline: `bandit -c .bandit`.
Execute with `make bandit`.

Output:

```
Test results:
	No issues identified.

Code scanned:
	Total lines of code: 82622
	Total lines skipped (#nosec): 8

Run metrics:
	Total issues (by severity):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
	Total issues (by confidence):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
Files skipped (0):
```

### Coverage Results for v0.8.5

Commandline: `python3-coverage run --branch --append <file> && python3-coverage report --sort cover --precision 1`.

Execute with:

```
make coverage
make coverage-ansible
make coverage-cluster
```

Output:

```
Name                                                  Stmts   Miss Branch BrPart  Cover
---------------------------------------------------------------------------------------
clustermanagementtoolkit/listgetters.py                1212   1006    654     12  15.6%
clustermanagementtoolkit/infogetters.py                1695   1346   1020     23  19.3%
clustermanagementtoolkit/cluster_actions.py             223    175     72      3  19.3%
clustermanagementtoolkit/curses_helper.py              2394   1811   1124     21  21.0%
clustermanagementtoolkit/kubernetes_helper.py          1494   1045    760     62  25.8%
clustermanagementtoolkit/logparser.py                  2008   1384   1125     32  26.6%
clustermanagementtoolkit/networkio.py                   364    258    185      3  27.3%
clustermanagementtoolkit/listgetters_async.py           119     76     54      2  31.8%
clustermanagementtoolkit/checks.py                      635    341    248      0  43.9%
clustermanagementtoolkit/generators.py                  732    371    384     28  46.5%
clustermanagementtoolkit/formatters.py                  807    366    424     32  52.1%
clustermanagementtoolkit/datagetters.py                 277    125    142     16  53.0%
clustermanagementtoolkit/cmtlib.py                      659    161    388     31  73.3%
clustermanagementtoolkit/ansible_helper.py              805    207    490     24  73.4%
clustermanagementtoolkit/cmtio.py                       425     39    242     21  89.8%
clustermanagementtoolkit/reexecutor.py                   72      2     34      3  95.3%
clustermanagementtoolkit/itemgetters.py                 478     17    266     14  95.6%
clustermanagementtoolkit/ansithemeprint.py              216      7     84      3  96.0%
clustermanagementtoolkit/fieldgetters.py                 83      0     48      3  97.7%
clustermanagementtoolkit/cmtvalidators.py               324      6    200      2  98.1%
clustermanagementtoolkit/commandparser.py               444      1    250      2  99.6%
clustermanagementtoolkit/cmttypes.py                    471      1    178      0  99.8%
clustermanagementtoolkit/about.py                        18      0      0      0 100.0%
clustermanagementtoolkit/cmtio_yaml.py                   34      0      6      0 100.0%
clustermanagementtoolkit/cmtpaths.py                     89      0      0      0 100.0%
clustermanagementtoolkit/cni_data.py                     58      0      8      0 100.0%
clustermanagementtoolkit/helptexts.py                    23      0      0      0 100.0%
clustermanagementtoolkit/kubernetes_resources.py          3      0      0      0 100.0%
clustermanagementtoolkit/objgetters.py                   56      0     12      0 100.0%
clustermanagementtoolkit/pvtypes.py                       1      0      0      0 100.0%
clustermanagementtoolkit/recommended_permissions.py      11      0      0      0 100.0%
---------------------------------------------------------------------------------------
TOTAL                                                 16230   8745   8398    337  43.5%
```

### Flake8 Results for v0.8.5

Commandline: `flake8 --max-line-length 100 --ignore F841,W503 --statistics`.
Execute with `make flake8`.

Output:

No output.

### mypy Results for v0.8.5

Commandline: `mypy --follow-imports silent --explicit-package-bases --ignore-missing --disallow-untyped-calls --disallow-untyped-defs --disallow-incomplete-defs --check-untyped-defs --disallow-untyped-decorators --warn-redundant-casts --warn-unused-ignores`.
Execute with `make mypy-markdown`.

| Source file                                         | Score                                                 |
| :-------------------------------------------------- | :---------------------------------------------------- |
| cmt                                                 | Success: no issues found in 1 source file             |
| cmtadm                                              | Success: no issues found in 1 source file             |
| cmt-install                                         | Success: no issues found in 1 source file             |
| cmtinv                                              | Success: no issues found in 1 source file             |
| cmu                                                 | **Found 91 errors in 1 file (checked 1 source file)** |
| clustermanagementtoolkit/about.py                   | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/ansible_helper.py          | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/ansithemeprint.py          | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/checks.py                  | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cluster_actions.py         | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtio.py                   | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtio_yaml.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtlib.py                  | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtpaths.py                | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmttypes.py                | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cmtvalidators.py           | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/cni_data.py                | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/commandparser.py           | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/curses_helper.py           | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/datagetters.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/fieldgetters.py            | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/formatters.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/generators.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/helptexts.py               | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/infogetters.py             | **Found 18 errors in 1 file (checked 1 source file)** |
| clustermanagementtoolkit/itemgetters.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/kubernetes_helper.py       | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/kubernetes_resources.py    | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/listgetters.py             | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/listgetters_async.py       | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/logparser.py               | **Found 62 errors in 1 file (checked 1 source file)** |
| clustermanagementtoolkit/networkio.py               | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/objgetters.py              | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/pvtypes.py                 | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/recommended_permissions.py | Success: no issues found in 1 source file             |
| clustermanagementtoolkit/reexecutor.py              | Success: no issues found in 1 source file             |

### Pylint Results for v0.8.5

Commandline: `pylint --py-version 3.9 --disable W0511 --enable useless-suppression`.
Table generated with `make pylint-markdown`.
Currently all complaints are due to missing function or method docstrings.

| Source file                                         | Score    |
| :-------------------------------------------------- | -------: |
| cmt                                                 | 10.00/10 |
| cmtadm                                              | 10.00/10 |
| cmt-install                                         | 10.00/10 |
| cmtinv                                              | 10.00/10 |
| cmu                                                 | 10.00/10 |
| clustermanagementtoolkit/about.py                   | 10.00/10 |
| clustermanagementtoolkit/ansible_helper.py          | 10.00/10 |
| clustermanagementtoolkit/ansithemeprint.py          | 10.00/10 |
| clustermanagementtoolkit/checks.py                  | 10.00/10 |
| clustermanagementtoolkit/cluster_actions.py         | 10.00/10 |
| clustermanagementtoolkit/cmtio.py                   | 10.00/10 |
| clustermanagementtoolkit/cmtio_yaml.py              | 10.00/10 |
| clustermanagementtoolkit/cmtlib.py                  | 10.00/10 |
| clustermanagementtoolkit/cmtpaths.py                | 10.00/10 |
| clustermanagementtoolkit/cmttypes.py                | 10.00/10 |
| clustermanagementtoolkit/cmtvalidators.py           | 10.00/10 |
| clustermanagementtoolkit/cni_data.py                | 10.00/10 |
| clustermanagementtoolkit/commandparser.py           | 10.00/10 |
| clustermanagementtoolkit/curses_helper.py           | 10.00/10 |
| clustermanagementtoolkit/datagetters.py             | 10.00/10 |
| clustermanagementtoolkit/fieldgetters.py            | 10.00/10 |
| clustermanagementtoolkit/formatters.py              | 10.00/10 |
| clustermanagementtoolkit/generators.py              | 10.00/10 |
| clustermanagementtoolkit/helptexts.py               | 10.00/10 |
| clustermanagementtoolkit/infogetters.py             | 10.00/10 |
| clustermanagementtoolkit/itemgetters.py             | 10.00/10 |
| clustermanagementtoolkit/kubernetes_helper.py       | 10.00/10 |
| clustermanagementtoolkit/kubernetes_resources.py    | 10.00/10 |
| clustermanagementtoolkit/listgetters.py             | 10.00/10 |
| clustermanagementtoolkit/listgetters_async.py       | 10.00/10 |
| clustermanagementtoolkit/logparser.py               | 10.00/10 |
| clustermanagementtoolkit/networkio.py               | 10.00/10 |
| clustermanagementtoolkit/objgetters.py              | 10.00/10 |
| clustermanagementtoolkit/pvtypes.py                 | 10.00/10 |
| clustermanagementtoolkit/recommended_permissions.py | 10.00/10 |
| clustermanagementtoolkit/reexecutor.py              | 10.00/10 |

### Regexploit Results for v0.8.5

Commandline: `regexploit`.
Execute with `make regexploit`.

Output:

```
Running regexploit to check for ReDoS attacks

Checking executables
Processed 67 regexes

Checking libraries
Processed 142 regexes
```

### Ruff Results for v0.8.5

Commandline: `ruff check --target-version py39`.
Execute with `make ruff`.

Output:

No output.

### Semgrep Results for v0.8.5

Commandline: `semgrep scan --exclude-rule "generic.secrets.security.detected-generic-secret.detected-generic-secret.semgrep-legacy.30980" --exclude-rule "python.flask.security.xss.audit.direct-use-of-jinja2.direct-use-of-jinja2" --exclude "*.yaml" --exclude "*.j2" --exclude "*.json" --timeout=0 --no-git-ignore`.
Execute with `make semgrep`.

Output:

```
┌──────────────┐
│ Scan Summary │
└──────────────┘
Some files were skipped or only partially analyzed.
  Partially scanned: 3 files only partially analyzed due to parsing or internal Semgrep errors
  Scan skipped: 997 files matching --exclude patterns, 63 files matching .semgrepignore patterns
  For a full list of skipped files, run semgrep with the --verbose flag.

Ran 693 rules on 97 files: 0 findings.
```

### validate_playbooks Results for v0.8.5

Commandline: `ansible-lint`.
Execute with: `make validate_playbooks`.

```
Passed: 0 failure(s), 0 warning(s) on 54 files. Last profile that met the validation criteria was 'production'.
```

### validate_yaml Results for v0.8.5

Commandline: `tests/validate_yaml`.
Execute with: `make validate_yaml`.

Output:

```
Summary:
     fail: 0
     skip: 3
  success: 863
    total: 866
```

### YAMLlint Results for v0.8.5

Commandline: `yamllint`.
Execute with `make yamllint`.

Output:

No output.

---

* [v0.8.4](#v084)
    * [Downloads](#downloads-for-v084)
        * [Source Code](#source-code-for-v084)
        * [Distro Packages](#distro-packages-for-v084)
    * [General Release Notes](#general-release-notes-for-v084)
    * [Urgent Upgrade Notes](#urgent-upgrade-notes-for-v084)
    * [Changes by Component](#changes-by-component-in-v084)
        * [Changes to _cmt_](#changes-to-cmt-in-v084)
        * [Changes to _cmtadm_](#changes-to-cmtadm-in-v084)
        * [Changes to _cmtinv_](#changes-to-cmtinv-in-v084)
        * [Changes to _cmu_](#changes-to-cmu-in-v084)
        * [Changes to other files](#changes-to-other-files-in-v084)
    * [Fixed Issues](#fixed-issues-in-v084)
    * [Known Regressions](#known-regressions-in-v084)
    * [Dependencies](#dependencies-for-v084)
    * [Test Results](#test-results-for-v084)
        * [Bandit](#bandit-results-for-v084)
        * [Coverage](#coverage-results-for-v084)
        * [Flake8](#flake8-results-for-v084)
        * [Pylint](#pylint-results-for-v084)
        * [Regexploit](#regexploit-results-for-v084)
        * [Ruff](#ruff-results-for-v084)
        * [Semgrep](#semgrep-results-for-v084)
        * [validate_playbooks](#validate_playbooks-results-for-v084)
        * [validate_yaml](#validate_yaml-results-for-v084)
        * [YAMLlint](#yamllint-results-for-v084)

# v0.8.4

## Downloads for v0.8.4

### Source Code for v0.8.4

CMT v0.8.4 does not include source code tarballs. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with source code tarballs.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) | `fixme` |
-->

### Distro packages for v0.8.4

CMT v0.8.4 does not include distro packages. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with distro packages.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) (Debian 11+ amd64 / Ubuntu 22.04+) | `fixme` |
| [fixme](https://fixme) (RHEL 9+ amd64) | `fixme` |
| [fixme](https://fixme) (SLES/openSUSE 15.4+ amd64) | `fixme` |
-->

## General Release Notes for v0.8.4

This is a tagged release of __Cluster Management Toolkit for Kubernetes__ (CMT).
It provides support for setting up Kubernetes clusters either using templates (recommended)
or step by step.

It also provides tools for managing the underlying hosts (and, optionally, hosts
that are not part of the cluster) using Ansible.

Finally it contains a Curses-based user interface (`cmu`) that provides an overview
of the cluster objects and their relations; for instance the user interface provides
links from the Pod view directly to its controller, config maps, logs, namespace,
secrets, etc.

## Urgent Upgrade Notes for v0.8.4

This release contains another fix for the Kubernetes version check.

## Changes by Component in v0.8.4

### Changes to _cmt_ in v0.8.4

No changes.

### Changes to _cmtadm_ in v0.8.4

* `cmtadm check-versions` now has a `--force` option.

### Changes to _cmtinv_ in v0.8.4

No changes.

### Changes to _cmu_ in v0.8.4

No changes.

### Changes to other files in v0.8.4

* `sources/antrea.yaml`, `sources/calico.yaml`, `sources/cilium.yaml`, and `views/__VersionData.yaml`: show version information for antctl, cilium-cli, and calicoctl (if installed).
* `sources/kubernetes.yaml` now uses the correct version check helper.
* `listgetters.py`: listgetter_files() now has an option to skip empty or missing items.

## Fixed Issues in v0.8.4

Fix version check for Kubernetes.

## Known Regressions in v0.8.4

Pylint fails to test the executables; this is an issue in Pylint though, not in CMT.

## Known Issues in v0.8.4

* The UI flickers until data has been populated; it can also flicker in certain other scenarios.
* The version data view in the UI does not refresh the version data.
  The version data can be refreshed using `cmtadm cv`.
* Installing to the system path is currently not supported.

## Dependencies for v0.8.4

### Python

| PIP Name       | Minimum Version | Note                                    |
| :------------- | :-------------- | :-------------------------------------- |
| ansible-runner | 2.1.3           | openSUSE/SLES/RHEL, unsupported distros |
| cryptography   |                 | openSUSE, unsupported distros           |
| natsort        | 8.0.2           | openSUSE/SLES/RHEL, unsupported distros |
| paramiko       |                 | openSUSE/SLES/RHEL, unsupported distros |
| PyYAML         | 6.0             | Unsupported distros                     |
| ujson          | 5.4.0           | openSUSE/SLES/RHEL, unsupported distros |
| urllib3        | 1.26.18         | openSUSE/SLES, unsupported distros      |
| validators     | 0.22.0          | openSUSE/SLES/RHEL, unsupported distros |

### Distro Packages

| Package Name           | Distro             |
| :--------------------- | :----------------- |
| ansible                | Debian/Ubuntu/SUSE |
| python3-ansible-runner | Debian/Ubuntu      |
| python3-cryptographya  | Debian/RHEL/Ubuntu |
| python3-natsort        | Debian/Ubuntu      |
| python3-paramiko       | Debian/Ubuntu      |
| python3-pip            | Debian/Ubuntu      |
| python3-pyyaml         | RHEL               |
| python3-ujson          | Debian/Ubuntu      |
| python3-urllib3        | Debian/Ubuntu/RHEL |
| python3-validators     | Debian/Ubuntu      |
| python3-yaml           | Debian/Ubuntu      |
| sshpass                | All                |

### Manual Installation or Unknown Distro Packages

| Software | Distro              |
| :------- | :------------------ |
| ansible  | Unsupported distros |
| sshpass  | Unsupported distros |

## Test Results for v0.8.4

Before release the code quality has been checked with _pylint_, _flake8_, _mypy_, and _ruff_.
The code has been checked for security issues using _bandit_, _regexploit_, and _semgrep_.
The _Ansible_ playbooks have been checked using _ansible-lint_.
YAML-files have been checked using _yamllint_ and validated against predefined schemas.
Unit-test coverage has been measured using _python3-coverage_.

The results of these tests are as follows:

### Bandit Results for v0.8.4

Commandline: `bandit -c .bandit`.
Execute with `make bandit`.

Output:

```
Test results:
        No issues identified.

Code scanned:
        Total lines of code: 71488
        Total lines skipped (#nosec): 15

Run metrics:
        Total issues (by severity):
                Undefined: 0.0
                Low: 0.0
                Medium: 0.0
                High: 0.0
        Total issues (by confidence):
                Undefined: 0.0
                Low: 0.0
                Medium: 0.0
                High: 0.0
Files skipped (0):
```

### Coverage Results for v0.8.4

Commandline: `python3-coverage run --branch --append <file> && python3-coverage report --sort cover --precision 1`.

Execute with:

```
make coverage
make coverage-ansible
make coverage-cluster
```

Output:

```
Name                         Stmts   Miss Branch BrPart  Cover
--------------------------------------------------------------
listgetters_async.py           119    100     58      0  10.7%
listgetters.py                1172    959    636     17  15.0%
curses_helper.py              2393   1832   1118     68  19.2%
checks.py                      609    457    226     28  19.6%
networkio.py                   288    218    149      6  21.1%
itemgetters.py                 443    323    254      0  23.8%
logparser.py                  1898   1282   1055     30  27.9%
generators.py                  740    494    390      5  30.2%
infogetters.py                 420    288    208      2  33.4%
kubernetes_helper.py          1433    852    748    103  33.7%
fieldgetters.py                 80     39     46     11  41.3%
datagetters.py                 274    148    142     11  42.5%
formatters.py                  767    324    408     29  54.6%
ansible_helper.py              796    199    488     27  73.8%
cmtlib.py                      604    106    346     28  80.2%
cmtio.py                       423     35    240     17  91.0%
reexecutor.py                   72      2     34      3  95.3%
ansithemeprint.py              211      1     80      3  98.6%
cmtvalidators.py               324      1    200      1  99.6%
commandparser.py               411      0    254      1  99.8%
about.py                        19      0      0      0 100.0%
cmtio_yaml.py                   34      0      6      0 100.0%
cmtpaths.py                     80      0      0      0 100.0%
cmttypes.py                    468      0    178      0 100.0%
cni_data.py                     38      0      8      0 100.0%
helptexts.py                    23      0      0      0 100.0%
kubernetes_resources.py          4      0      0      0 100.0%
objgetters.py                   55      0     12      0 100.0%
pvtypes.py                       2      0      0      0 100.0%
recommended_permissions.py      11      0      0      0 100.0%
--------------------------------------------------------------
TOTAL                        14211   7660   7284    390  42.8%
```


### Flake8 Results for v0.8.4

Commandline: `flake8 --max-line-length 100 --ignore F841,W503 --statistics`.
Execute with `make flake8`.

Output:

No output.

### mypy Results for v0.8.4

Commandline: `mypy --ignore-missing --disallow-untyped-calls --disallow-untyped-defs --disallow-incomplete-defs --check-untyped-defs --disallow-untyped-decorators`.
Execute with `make mypy-markdown`.

| Source file             | Score                                                   |
| :---------------------- | :------------------------------------------------------ |
| cmt                     | Success: no issues found in 1 source file               |
| cmtadm                  | Success: no issues found in 1 source file               |
| cmt-install             | Success: no issues found in 1 source file               |
| cmtinv                  | Success: no issues found in 1 source file               |
| cmu                     | __Found 545 errors in 2 files (checked 1 source file)__ |
| about.py                | Success: no issues found in 1 source file               |
| ansible_helper.py       | Success: no issues found in 1 source file               |
| ansithemeprint.py       | Success: no issues found in 1 source file               |
| checks.py               | Success: no issues found in 1 source file               |
| cmtio.py                | Success: no issues found in 1 source file               |
| cmtio_yaml.py           | Success: no issues found in 1 source file               |
| cmtlib.py               | Success: no issues found in 1 source file               |
| cmtpaths.py             | Success: no issues found in 1 source file               |
| cmttypes.py             | Success: no issues found in 1 source file               |
| cmtvalidators.py        | Success: no issues found in 1 source file               |
| cni_data.py             | Success: no issues found in 1 source file               |
| commandparser.py        | Success: no issues found in 1 source file               |
| curses_helper.py        | Success: no issues found in 1 source file               |
| datagetters.py          | Success: no issues found in 1 source file               |
| fieldgetters.py         | Success: no issues found in 1 source file               |
| formatters.py           | Success: no issues found in 1 source file               |
| generators.py           | Success: no issues found in 1 source file               |
| helptexts.py            | Success: no issues found in 1 source file               |
| infogetters.py          | Success: no issues found in 1 source file               |
| itemgetters.py          | Success: no issues found in 1 source file               |
| kubernetes_helper.py    | Success: no issues found in 1 source file               |
| kubernetes_resources.py | Success: no issues found in 1 source file               |
| listgetters.py          | Success: no issues found in 1 source file               |
| listgetters_async.py    | Success: no issues found in 1 source file               |
| logparser.py            | __Found 103 errors in 1 file (checked 1 source file)__  |
| networkio.py            | Success: no issues found in 1 source file               |
| objgetters.py           | Success: no issues found in 1 source file               |
| pvtypes.py              | Success: no issues found in 1 source file               |
| reexecutor.py           | Success: no issues found in 1 source file               |

### Pylint Results for v0.8.4

**N/A**. Pylint seems to be broken in Debian at the moment and crashes during testing.

### Regexploit Results for v0.8.4

Commandline: `regexploit`.
Execute with `make regexploit`.

Output:

```
Running regexploit to check for ReDoS attacks

Checking executables
Processed 44 regexes

Checking libraries
Processed 117 regexes
```

### Ruff Results for v0.8.4

Commandline: `ruff`.
Execute with `make ruff`.

Output:

No output.

### Semgrep Results for v0.8.4

Commandline: `semgrep scan --exclude-rule "generic.secrets.security.detected-generic-secret.detected-generic-secret.semgrep-legacy.30980" --timeout=0 --no-git-ignore`.
Execute with `make semgrep`.

Output:

```
┌──── ○○○ ────┐
│ Semgrep CLI │
└─────────────┘

Scanning 911 files with:

✔ Semgrep OSS
  ✔ Basic security coverage for first-party code vulnerabilities.

✔ Semgrep Code (SAST)
  ✔ Find and fix vulnerabilities in the code you write with advanced scanning and expert security rules.

✘ Semgrep Supply Chain (SCA)
  ✘ Find and fix the reachable vulnerabilities in your OSS dependencies.

  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╸ 100% 0:00:38


┌──────────────┐
│ Scan Summary │
└──────────────┘
Some files were skipped or only partially analyzed.
  Partially scanned: 2 files only partially analyzed due to parsing or internal Semgrep errors
  Scan skipped: 73 files matching .semgrepignore patterns
  For a full list of skipped files, run semgrep with the --verbose flag.

Ran 472 rules on 838 files: 0 findings.

✨ If Semgrep missed a finding, please send us feedback to let us know!
    See https://semgrep.dev/docs/reporting-false-negatives/
```

### validate_playbooks Results for v0.8.4

Commandline: `ansible-lint`.
Execute with: `make validate_playbooks`.

`Passed: 0 failure(s), 0 warning(s) on 55 files. Last profile that met the validation criteria was 'production'.`

### validate_yaml Results for v0.8.4

Commandline: `tests/validate_yaml`.
Execute with: `make validate_yaml`.

Output:

```
Summary:
     fail: 0
     skip: 1
  success: 641
    total: 642
```

### YAMLlint Results for v0.8.4

Commandline: `yamllint`.
Execute with `make yamllint`.

Output:

No output.

---

* [v0.8.3](#v083)
    * [Downloads](#downloads-for-v083)
        * [Source Code](#source-code-for-v083)
        * [Distro Packages](#distro-packages-for-v083)
    * [General Release Notes](#general-release-notes-for-v083)
    * [Urgent Upgrade Notes](#urgent-upgrade-notes-for-v083)
    * [Changes by Component](#changes-by-component-in-v083)
        * [Changes to _cmt_](#changes-to-cmt-in-v083)
        * [Changes to _cmtadm_](#changes-to-cmtadm-in-v083)
        * [Changes to _cmtinv_](#changes-to-cmtinv-in-v083)
        * [Changes to _cmu_](#changes-to-cmu-in-v083)
        * [Changes to other files](#changes-to-other-files-in-v083)
    * [Fixed Issues](#fixed-issues-in-v083)
    * [Known Regressions](#known-regressions-in-v083)
    * [Dependencies](#dependencies-for-v083)
    * [Test Results](#test-results-for-v083)
        * [Bandit](#bandit-results-for-v083)
        * [Coverage](#coverage-results-for-v083)
        * [Flake8](#flake8-results-for-v083)
        * [Pylint](#pylint-results-for-v083)
        * [Regexploit](#regexploit-results-for-v083)
        * [Ruff](#ruff-results-for-v083)
        * [Semgrep](#semgrep-results-for-v083)
        * [validate_playbooks](#validate_playbooks-results-for-v083)
        * [validate_yaml](#validate_yaml-results-for-v083)
        * [YAMLlint](#yamllint-results-for-v083)

# v0.8.3

## Downloads for v0.8.3

### Source Code for v0.8.3

CMT v0.8.3 does not include source code tarballs. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with source code tarballs.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) | `fixme` |
-->

### Distro packages for v0.8.3

CMT v0.8.3 does not include distro packages. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with distro packages.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) (Debian 11+ amd64 / Ubuntu 22.04+) | `fixme` |
| [fixme](https://fixme) (RHEL 9+ amd64) | `fixme` |
| [fixme](https://fixme) (SLES/openSUSE 15.4+ amd64) | `fixme` |
-->

## General Release Notes for v0.8.3

This is a tagged release of __Cluster Management Toolkit for Kubernetes__ (CMT).
It provides support for setting up Kubernetes clusters either using templates (recommended)
or step by step.

It also provides tools for managing the underlying hosts (and, optionally, hosts
that are not part of the cluster) using Ansible.

Finally it contains a Curses-based user interface (`cmu`) that provides an overview
of the cluster objects and their relations; for instance the user interface provides
links from the Pod view directly to its controller, config maps, logs, namespace,
secrets, etc.

## Urgent Upgrade Notes for v0.8.3

This release fixes the check for new github-releases of Kubernetes and other components.

## Changes by Component in v0.8.3

### Changes to _cmt_ in v0.8.3

* The github-release check is now correct.

### Changes to _cmtadm_ in v0.8.3

* The github-release check is now correct.

### Changes to _cmtinv_ in v0.8.3

No changes.

### Changes to _cmu_ in v0.8.3

No changes.

### Changes to other files in v0.8.3

* `sources/helm.yaml` + `views/__VersionData.yaml`: show version information for Helm (if installed).

## Fixed Issues in v0.8.3

The check for new github-releases of Kubernetes and other components.

## Known Regressions in v0.8.3

Pylint fails to test the executables; this is an issue in Pylint though, not in CMT.

## Known Issues in v0.8.3

* The UI flickers until data has been populated; it can also flicker in certain other scenarios.
* The version data view in the UI does not refresh the version data.
  The version data can be refreshed using `cmtadm cv`.
* Installing to the system path is currently not supported.

## Dependencies for v0.8.3

### Python

| PIP Name       | Minimum Version | Note                                    |
| :------------- | :-------------- | :-------------------------------------- |
| ansible-runner | 2.1.3           | openSUSE/SLES/RHEL, unsupported distros |
| cryptography   |                 | openSUSE, unsupported distros           |
| natsort        | 8.0.2           | openSUSE/SLES/RHEL, unsupported distros |
| paramiko       |                 | openSUSE/SLES/RHEL, unsupported distros |
| PyYAML         | 6.0             | Unsupported distros                     |
| ujson          | 5.4.0           | openSUSE/SLES/RHEL, unsupported distros |
| urllib3        | 1.26.18         | openSUSE/SLES, unsupported distros      |
| validators     | 0.22.0          | openSUSE/SLES/RHEL, unsupported distros |

### Distro Packages

| Package Name           | Distro             |
| :--------------------- | :----------------- |
| ansible                | Debian/Ubuntu/SUSE |
| python3-ansible-runner | Debian/Ubuntu      |
| python3-cryptographya  | Debian/RHEL/Ubuntu |
| python3-natsort        | Debian/Ubuntu      |
| python3-paramiko       | Debian/Ubuntu      |
| python3-pip            | Debian/Ubuntu      |
| python3-pyyaml         | RHEL               |
| python3-ujson          | Debian/Ubuntu      |
| python3-urllib3        | Debian/Ubuntu/RHEL |
| python3-validators     | Debian/Ubuntu      |
| python3-yaml           | Debian/Ubuntu      |
| sshpass                | All                |

### Manual Installation or Unknown Distro Packages

| Software | Distro              |
| :------- | :------------------ |
| ansible  | Unsupported distros |
| sshpass  | Unsupported distros |

## Test Results for v0.8.3

Before release the code quality has been checked with _pylint_, _flake8_, _mypy_, and _ruff_.
The code has been checked for security issues using _bandit_, _regexploit_, and _semgrep_.
The _Ansible_ playbooks have been checked using _ansible-lint_.
YAML-files have been checked using _yamllint_ and validated against predefined schemas.
Unit-test coverage has been measured using _python3-coverage_.

The results of these tests are as follows:

### Bandit Results for v0.8.3

Commandline: `bandit -c .bandit`.
Execute with `make bandit`.

Output:

```
Test results:
        No issues identified.

Code scanned:
        Total lines of code: 71473
        Total lines skipped (#nosec): 15

Run metrics:
        Total issues (by severity):
                Undefined: 0.0
                Low: 0.0
                Medium: 0.0
                High: 0.0
        Total issues (by confidence):
                Undefined: 0.0
                Low: 0.0
                Medium: 0.0
                High: 0.0
Files skipped (0):
```

### Coverage Results for v0.8.3

Commandline: `python3-coverage run --branch --append <file> && python3-coverage report --sort cover --precision 1`.

Execute with:

```
make coverage
make coverage-ansible
make coverage-cluster
```

Output:

```
Name                         Stmts   Miss Branch BrPart  Cover
--------------------------------------------------------------
listgetters_async.py           119    100     58      0  10.7%
listgetters.py                1169    961    634     17  15.0%
curses_helper.py              2393   1832   1118     68  19.2%
checks.py                      609    457    226     28  19.6%
networkio.py                   288    218    149      6  21.1%
itemgetters.py                 443    323    254      0  23.8%
logparser.py                  1898   1282   1055     30  27.9%
generators.py                  740    494    390      5  30.2%
infogetters.py                 420    288    208      2  33.4%
kubernetes_helper.py          1433    852    748    103  33.7%
fieldgetters.py                 80     39     46     11  41.3%
datagetters.py                 274    148    142     11  42.5%
formatters.py                  767    324    408     29  54.6%
ansible_helper.py              796    199    488     27  73.8%
cmtlib.py                      604    106    346     28  80.2%
cmtio.py                       423     35    240     17  91.0%
reexecutor.py                   72      2     34      3  95.3%
ansithemeprint.py              211      1     80      3  98.6%
cmtvalidators.py               324      1    200      1  99.6%
commandparser.py               411      0    254      1  99.8%
about.py                        19      0      0      0 100.0%
cmtio_yaml.py                   34      0      6      0 100.0%
cmtpaths.py                     80      0      0      0 100.0%
cmttypes.py                    468      0    178      0 100.0%
cni_data.py                     38      0      8      0 100.0%
helptexts.py                    23      0      0      0 100.0%
kubernetes_resources.py          4      0      0      0 100.0%
objgetters.py                   55      0     12      0 100.0%
pvtypes.py                       2      0      0      0 100.0%
recommended_permissions.py      11      0      0      0 100.0%
--------------------------------------------------------------
TOTAL                        14208   7662   7282    390  42.8%
```


### Flake8 Results for v0.8.3

Commandline: `flake8 --max-line-length 100 --ignore F841,W503 --statistics`.
Execute with `make flake8`.

Output:

No output.

### mypy Results for v0.8.3

Commandline: `mypy --ignore-missing --disallow-untyped-calls --disallow-untyped-defs --disallow-incomplete-defs --check-untyped-defs --disallow-untyped-decorators`.
Execute with `make mypy-markdown`.

| Source file             | Score                                                   |
| :---------------------- | :------------------------------------------------------ |
| cmt                     | Success: no issues found in 1 source file               |
| cmtadm                  | Success: no issues found in 1 source file               |
| cmt-install             | Success: no issues found in 1 source file               |
| cmtinv                  | Success: no issues found in 1 source file               |
| cmu                     | __Found 545 errors in 2 files (checked 1 source file)__ |
| about.py                | Success: no issues found in 1 source file               |
| ansible_helper.py       | Success: no issues found in 1 source file               |
| ansithemeprint.py       | Success: no issues found in 1 source file               |
| checks.py               | Success: no issues found in 1 source file               |
| cmtio.py                | Success: no issues found in 1 source file               |
| cmtio_yaml.py           | Success: no issues found in 1 source file               |
| cmtlib.py               | Success: no issues found in 1 source file               |
| cmtpaths.py             | Success: no issues found in 1 source file               |
| cmttypes.py             | Success: no issues found in 1 source file               |
| cmtvalidators.py        | Success: no issues found in 1 source file               |
| cni_data.py             | Success: no issues found in 1 source file               |
| commandparser.py        | Success: no issues found in 1 source file               |
| curses_helper.py        | Success: no issues found in 1 source file               |
| datagetters.py          | Success: no issues found in 1 source file               |
| fieldgetters.py         | Success: no issues found in 1 source file               |
| formatters.py           | Success: no issues found in 1 source file               |
| generators.py           | Success: no issues found in 1 source file               |
| helptexts.py            | Success: no issues found in 1 source file               |
| infogetters.py          | Success: no issues found in 1 source file               |
| itemgetters.py          | Success: no issues found in 1 source file               |
| kubernetes_helper.py    | Success: no issues found in 1 source file               |
| kubernetes_resources.py | Success: no issues found in 1 source file               |
| listgetters.py          | Success: no issues found in 1 source file               |
| listgetters_async.py    | Success: no issues found in 1 source file               |
| logparser.py            | __Found 103 errors in 1 file (checked 1 source file)__  |
| networkio.py            | Success: no issues found in 1 source file               |
| objgetters.py           | Success: no issues found in 1 source file               |
| pvtypes.py              | Success: no issues found in 1 source file               |
| reexecutor.py           | Success: no issues found in 1 source file               |

### Pylint Results for v0.8.3

**N/A**. Pylint seems to be broken in Debian at the moment and crashes during testing.

### Regexploit Results for v0.8.3

Commandline: `regexploit`.
Execute with `make regexploit`.

Output:

```
Running regexploit to check for ReDoS attacks

Checking executables
Processed 44 regexes

Checking libraries
Processed 117 regexes
```

### Ruff Results for v0.8.3

Commandline: `ruff`.
Execute with `make ruff`.

Output:

No output.

### Semgrep Results for v0.8.3

Commandline: `semgrep scan --exclude-rule "generic.secrets.security.detected-generic-secret.detected-generic-secret.semgrep-legacy.30980" --timeout=0 --no-git-ignore`.
Execute with `make semgrep`.

Output:

```
┌──── ○○○ ────┐
│ Semgrep CLI │
└─────────────┘

Scanning 911 files with:

✔ Semgrep OSS
  ✔ Basic security coverage for first-party code vulnerabilities.

✔ Semgrep Code (SAST)
  ✔ Find and fix vulnerabilities in the code you write with advanced scanning and expert security rules.

✘ Semgrep Supply Chain (SCA)
  ✘ Find and fix the reachable vulnerabilities in your OSS dependencies.

  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╸ 100% 0:00:37


┌──────────────┐
│ Scan Summary │
└──────────────┘
Some files were skipped or only partially analyzed.
  Partially scanned: 2 files only partially analyzed due to parsing or internal Semgrep errors
  Scan skipped: 73 files matching .semgrepignore patterns
  For a full list of skipped files, run semgrep with the --verbose flag.

Ran 483 rules on 838 files: 0 findings.

⏫  A new version of Semgrep is available. See https://semgrep.dev/docs/upgrading

✨ If Semgrep missed a finding, please send us feedback to let us know!
    See https://semgrep.dev/docs/reporting-false-negatives/
```

### validate_playbooks Results for v0.8.3

Commandline: `ansible-lint`.
Execute with: `make validate_playbooks`.

`Passed: 0 failure(s), 0 warning(s) on 55 files. Last profile that met the validation criteria was 'production'.`

### validate_yaml Results for v0.8.3

Commandline: `tests/validate_yaml`.
Execute with: `make validate_yaml`.

Output:

```
Summary:
     fail: 0
     skip: 1
  success: 641
    total: 642
```

### YAMLlint Results for v0.8.3

Commandline: `yamllint`.
Execute with `make yamllint`.

Output:

No output.

---

* [v0.8.2](#v082)
    * [Downloads](#downloads-for-v082)
        * [Source Code](#source-code-for-v082)
        * [Distro Packages](#distro-packages-for-v082)
    * [General Release Notes](#general-release-notes-for-v082)
    * [Urgent Upgrade Notes](#urgent-upgrade-notes-for-v082)
    * [Changes by Component](#changes-by-component-in-v082)
        * [Changes to _cmt_](#changes-to-cmt-in-v082)
        * [Changes to _cmtadm_](#changes-to-cmtadm-in-v082)
        * [Changes to _cmtinv_](#changes-to-cmtinv-in-v082)
        * [Changes to _cmu_](#changes-to-cmu-in-v082)
        * [Changes to other files](#changes-to-other-files-in-v082)
    * [Fixed Issues](#fixed-issues-in-v082)
    * [Known Regressions](#known-regressions-in-v082)
    * [Dependencies](#dependencies-for-v082)
    * [Test Results](#test-results-for-v082)
        * [Bandit](#bandit-results-for-v082)
        * [Coverage](#coverage-results-for-v082)
        * [Flake8](#flake8-results-for-v082)
        * [Pylint](#pylint-results-for-v082)
        * [Regexploit](#regexploit-results-for-v082)
        * [Ruff](#ruff-results-for-v082)
        * [Semgrep](#semgrep-results-for-v082)
        * [validate_playbooks](#validate_playbooks-results-for-v082)
        * [validate_yaml](#validate_yaml-results-for-v082)
        * [YAMLlint](#yamllint-results-for-v082)

# v0.8.2

## Downloads for v0.8.2

### Source Code for v0.8.2

CMT v0.8.2 does not include source code tarballs. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with source code tarballs.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) | `fixme` |
-->

### Distro packages for v0.8.2

CMT v0.8.2 does not include distro packages. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with distro packages.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) (Debian 11+ amd64 / Ubuntu 22.04+) | `fixme` |
| [fixme](https://fixme) (RHEL 9+ amd64) | `fixme` |
| [fixme](https://fixme) (SLES/openSUSE 15.4+ amd64) | `fixme` |
-->

## General Release Notes for v0.8.2

This is a tagged release of __Cluster Management Toolkit for Kubernetes__ (CMT).
It provides support for setting up Kubernetes clusters either using templates (recommended)
or step by step.

It also provides tools for managing the underlying hosts (and, optionally, hosts
that are not part of the cluster) using Ansible.

Finally it contains a Curses-based user interface (`cmu`) that provides an overview
of the cluster objects and their relations; for instance the user interface provides
links from the Pod view directly to its controller, config maps, logs, namespace,
secrets, etc.

## Urgent Upgrade Notes for v0.8.2

This release fixes crashes in _cmu_ and _cmtadm_.

## Changes by Component in v0.8.2

### Changes to _cmt_ in v0.8.2

Only cosmetic fixes.

### Changes to _cmtadm_ in v0.8.2

* `cmtadm create-cluster` can now create VM nodes.
* A bug in `cmtadm setup-control-plane` that could crash the program has been fixed.

### Changes to _cmtinv_ in v0.8.2

No changes.

### Changes to _cmu_ in v0.8.2

* Fix a crash when switching between different sets of fields
  where the Wide view isn't a strict superset of the Normal view.
* Fix a crash in the Containers view.
* Changing context now shows the update immediately.
* Pressing `J` will now show the object as JSON, just like `Y` shows the object as YAML.

### Changes to other files in v0.8.2

* _ruff_ has been added as a code linter.
* The Version View now lists Kubernetes, CMT, and (if installed) CRC.
* There's now a Node Resources view that lists all known resources that the nodes provide,
  as well as how much of them are allocatable. Currently Node Resources only has a list view.
* Several OpenShift-related views were improved.
* A lot of new unit-tests were added.
* More code refactoring.

## Fixed Issues in v0.8.2

Two crashes in _cmu_ and one crash in _cmtadm_; the the Changes sections for those components.

## Known Regressions in v0.8.2

Pylint fails to test the executables; this is an issue in Pylint though, not in CMT.

## Known Issues in v0.8.2

* The UI flickers until data has been populated; it can also flicker in certain other scenarios.
* The version data view in the UI does not refresh the version data.
  The version data can be refreshed using `cmtadm cv`.
* Installing to the system path is currently not supported.

## Dependencies for v0.8.2

### Python

| PIP Name       | Minimum Version | Note                                    |
| :------------- | :-------------- | :-------------------------------------- |
| ansible-runner | 2.1.3           | openSUSE/SLES/RHEL, unsupported distros |
| cryptography   |                 | openSUSE, unsupported distros           |
| natsort        | 8.0.2           | openSUSE/SLES/RHEL, unsupported distros |
| paramiko       |                 | openSUSE/SLES/RHEL, unsupported distros |
| PyYAML         | 6.0             | Unsupported distros                     |
| ujson          | 5.4.0           | openSUSE/SLES/RHEL, unsupported distros |
| urllib3        | 1.26.18         | openSUSE/SLES, unsupported distros      |
| validators     | 0.22.0          | openSUSE/SLES/RHEL, unsupported distros |

### Distro Packages

| Package Name           | Distro             |
| :--------------------- | :----------------- |
| ansible                | Debian/Ubuntu/SUSE |
| python3-ansible-runner | Debian/Ubuntu      |
| python3-cryptographya  | Debian/RHEL/Ubuntu |
| python3-natsort        | Debian/Ubuntu      |
| python3-paramiko       | Debian/Ubuntu      |
| python3-pip            | Debian/Ubuntu      |
| python3-pyyaml         | RHEL               |
| python3-ujson          | Debian/Ubuntu      |
| python3-urllib3        | Debian/Ubuntu/RHEL |
| python3-validators     | Debian/Ubuntu      |
| python3-yaml           | Debian/Ubuntu      |
| sshpass                | All                |

### Manual Installation or Unknown Distro Packages

| Software | Distro              |
| :------- | :------------------ |
| ansible  | Unsupported distros |
| sshpass  | Unsupported distros |

## Test Results for v0.8.2

Before release the code quality has been checked with _pylint_, _flake8_, _mypy_, and _ruff_.
The code has been checked for security issues using _bandit_, _regexploit_, and _semgrep_.
The _Ansible_ playbooks have been checked using _ansible-lint_.
YAML-files have been checked using _yamllint_ and validated against predefined schemas.
Unit-test coverage has been measured using _python3-coverage_.

The results of these tests are as follows:

### Bandit Results for v0.8.2

Commandline: `bandit -c .bandit`.
Execute with `make bandit`.

Output:

```
Test results:
        No issues identified.

Code scanned:
        Total lines of code: 71169
        Total lines skipped (#nosec): 15

Run metrics:
        Total issues (by severity):
                Undefined: 0.0
                Low: 0.0
                Medium: 0.0
                High: 0.0
        Total issues (by confidence):
                Undefined: 0.0
                Low: 0.0
                Medium: 0.0
                High: 0.0
Files skipped (0):
```

### Coverage Results for v0.8.2

Commandline: `python3-coverage run --branch --append <file> && python3-coverage report --sort cover --precision 1`.

Execute with:

```
make coverage
make coverage-ansible
make coverage-cluster
```

Output:

```
Name                         Stmts   Miss Branch BrPart  Cover
--------------------------------------------------------------
listgetters_async.py           119    100     58      0  10.7%
curses_helper.py              2390   2006   1116      4  13.6%
listgetters.py                1161    972    628     18  13.9%
checks.py                      609    457    226     28  19.6%
networkio.py                   283    214    145      6  21.3%
itemgetters.py                 443    323    254      0  23.8%
logparser.py                  1898   1282   1055     30  27.9%
generators.py                  740    494    390      5  30.2%
infogetters.py                 420    288    208      2  33.4%
kubernetes_helper.py          1433    852    748    103  33.7%
fieldgetters.py                 60     29     36      2  40.6%
datagetters.py                 274    148    142     11  42.5%
formatters.py                  767    324    408     29  54.6%
ansible_helper.py              796    199    488     27  73.8%
cmtlib.py                      604    106    346     28  80.2%
cmtio.py                       423     35    240     17  91.0%
reexecutor.py                   72      2     34      3  95.3%
ansithemeprint.py              211      1     80      3  98.6%
cmtvalidators.py               324      1    200      1  99.6%
commandparser.py               411      0    254      1  99.8%
about.py                        19      0      0      0 100.0%
cmtio_yaml.py                   34      0      6      0 100.0%
cmtpaths.py                     80      0      0      0 100.0%
cmttypes.py                    468      0    178      0 100.0%
cni_data.py                     38      0      8      0 100.0%
helptexts.py                    23      0      0      0 100.0%
kubernetes_resources.py          4      0      0      0 100.0%
objgetters.py                   55      0     12      0 100.0%
pvtypes.py                       2      0      0      0 100.0%
recommended_permissions.py      11      0      0      0 100.0%
--------------------------------------------------------------
TOTAL                        14172   7833   7260    318  41.8%
```


### Flake8 Results for v0.8.2

Commandline: `flake8 --max-line-length 100 --ignore F841,W503 --statistics`.
Execute with `make flake8`.

Output:

No output.

### mypy Results for v0.8.2

Commandline: `mypy --ignore-missing --disallow-untyped-calls --disallow-untyped-defs --disallow-incomplete-defs --check-untyped-defs --disallow-untyped-decorators`.
Execute with `make mypy-markdown`.

| Source file             | Score                                                   |
| :---------------------- | :------------------------------------------------------ |
| cmt                     | Success: no issues found in 1 source file               |
| cmtadm                  | Success: no issues found in 1 source file               |
| cmt-install             | Success: no issues found in 1 source file               |
| cmtinv                  | Success: no issues found in 1 source file               |
| cmu                     | __Found 545 errors in 2 files (checked 1 source file)__ |
| about.py                | Success: no issues found in 1 source file               |
| ansible_helper.py       | Success: no issues found in 1 source file               |
| ansithemeprint.py       | Success: no issues found in 1 source file               |
| checks.py               | Success: no issues found in 1 source file               |
| cmtio.py                | Success: no issues found in 1 source file               |
| cmtio_yaml.py           | Success: no issues found in 1 source file               |
| cmtlib.py               | Success: no issues found in 1 source file               |
| cmtpaths.py             | Success: no issues found in 1 source file               |
| cmttypes.py             | Success: no issues found in 1 source file               |
| cmtvalidators.py        | Success: no issues found in 1 source file               |
| cni_data.py             | Success: no issues found in 1 source file               |
| commandparser.py        | Success: no issues found in 1 source file               |
| curses_helper.py        | Success: no issues found in 1 source file               |
| datagetters.py          | Success: no issues found in 1 source file               |
| fieldgetters.py         | Success: no issues found in 1 source file               |
| formatters.py           | Success: no issues found in 1 source file               |
| generators.py           | Success: no issues found in 1 source file               |
| helptexts.py            | Success: no issues found in 1 source file               |
| infogetters.py          | Success: no issues found in 1 source file               |
| itemgetters.py          | Success: no issues found in 1 source file               |
| kubernetes_helper.py    | Success: no issues found in 1 source file               |
| kubernetes_resources.py | Success: no issues found in 1 source file               |
| listgetters.py          | Success: no issues found in 1 source file               |
| listgetters_async.py    | Success: no issues found in 1 source file               |
| logparser.py            | __Found 103 errors in 1 file (checked 1 source file)__  |
| networkio.py            | Success: no issues found in 1 source file               |
| objgetters.py           | Success: no issues found in 1 source file               |
| pvtypes.py              | Success: no issues found in 1 source file               |
| reexecutor.py           | Success: no issues found in 1 source file               |

### Pylint Results for v0.8.2

**N/A**. Pylint seems to be broken in Debian at the moment and crashes during testing.

### Regexploit Results for v0.8.2

Commandline: `regexploit`.
Execute with `make regexploit`.

Output:

```
Running regexploit to check for ReDoS attacks

Checking executables
Processed 44 regexes

Checking libraries
Processed 117 regexes
```

### Ruff Results for v0.8.2

Commandline: `ruff`.
Execute with `make ruff`.

Output:

No output.

### Semgrep Results for v0.8.2

Commandline: `semgrep scan --exclude-rule "generic.secrets.security.detected-generic-secret.detected-generic-secret.semgrep-legacy.30980" --timeout=0 --no-git-ignore`.
Execute with `make semgrep`.

Output:

```
┌──── ○○○ ────┐
│ Semgrep CLI │
└─────────────┘

Scanning 910 files with:

✔ Semgrep OSS
  ✔ Basic security coverage for first-party code vulnerabilities.

✔ Semgrep Code (SAST)
  ✔ Find and fix vulnerabilities in the code you write with advanced scanning and expert security rules.

✘ Semgrep Supply Chain (SCA)
  ✘ Find and fix the reachable vulnerabilities in your OSS dependencies.

  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╸ 100% 0:00:38


┌──────────────┐
│ Scan Summary │
└──────────────┘
Some files were skipped or only partially analyzed.
  Partially scanned: 2 files only partially analyzed due to parsing or internal Semgrep errors
  Scan skipped: 73 files matching .semgrepignore patterns
  For a full list of skipped files, run semgrep with the --verbose flag.

Ran 483 rules on 837 files: 0 findings.

✨ If Semgrep missed a finding, please send us feedback to let us know!
    See https://semgrep.dev/docs/reporting-false-negatives/
```

### validate_playbooks Results for v0.8.2

Commandline: `ansible-lint`.
Execute with: `make validate_playbooks`.

`Passed: 0 failure(s), 0 warning(s) on 55 files. Last profile that met the validation criteria was 'production'.`

### validate_yaml Results for v0.8.2

Commandline: `tests/validate_yaml`.
Execute with: `make validate_yaml`.

Output:

```
Summary:
     fail: 0
     skip: 1
  success: 641
    total: 642
```

### YAMLlint Results for v0.8.2

Commandline: `yamllint`.
Execute with `make yamllint`.

Output:

No output.

---

* [v0.8.1](#v081)
    * [Downloads](#downloads-for-v081)
        * [Source Code](#source-code-for-v081)
        * [Distro Packages](#distro-packages-for-v081)
    * [General Release Notes](#general-release-notes-for-v081)
    * [Urgent Upgrade Notes](#urgent-upgrade-notes-for-v081)
    * [Changes by Component](#changes-by-component-in-v081)
        * [Changes to _cmt_](#changes-to-cmt-in-v081)
        * [Changes to _cmtadm_](#changes-to-cmtadm-in-v081)
        * [Changes to _cmtinv_](#changes-to-cmtinv-in-v081)
        * [Changes to _cmu_](#changes-to-cmu-in-v081)
        * [Changes to other files](#changes-to-other-files-in-v081)
    * [Fixed Issues](#fixed-issues-in-v081)
    * [Known Regressions](#known-regressions-in-v081)
    * [Dependencies](#dependencies-for-v081)
    * [Test Results](#test-results-for-v081)
        * [Bandit](#bandit-results-for-v081)
        * [Flake8](#flake8-results-for-v081)
        * [Pylint](#pylint-results-for-v081)
        * [Regexploit](#regexploit-results-for-v081)
        * [Semgrep](#semgrep-results-for-v081)
        * [validate_playbooks](#validate_playbooks-results-for-v081)
        * [validate_yaml](#validate_yaml-results-for-v081)
        * [YAMLlint](#yamllint-results-for-v081)

# v0.8.1

## Downloads for v0.8.1

### Source Code for v0.8.1

CMT v0.8.1 does not include source code tarballs. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with source code tarballs.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) | `fixme` |
-->

### Distro packages for v0.8.1

CMT v0.8.1 does not include distro packages. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with distro packages.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) (Debian 11+ amd64 / Ubuntu 22.04+) | `fixme` |
| [fixme](https://fixme) (RHEL 9+ amd64) | `fixme` |
| [fixme](https://fixme) (SLES/openSUSE 15.4+ amd64) | `fixme` |
-->

## General Release Notes for v0.8.1

This is a tagged release of __Cluster Management Toolkit for Kubernetes__ (CMT).
It provides support for setting up Kubernetes clusters either using templates (recommended)
or step by step.

It also provides tools for managing the underlying hosts (and, optionally, hosts
that are not part of the cluster) using Ansible.

Finally it contains a Curses-based user interface (`cmu`) that provides an overview
of the cluster objects and their relations; for instance the user interface provides
links from the Pod view directly to its controller, config maps, logs, namespace,
secrets, etc.

## Urgent Upgrade Notes for v0.8.1

Unknown APIs causes the Custom Resource Definition view to crash.

## Changes by Component in v0.8.1

### Changes to _cmt_ in v0.8.1

N/A; this is the first release.

### Changes to _cmtadm_ in v0.8.1

N/A; this is the first release.

### Changes to _cmtinv_ in v0.8.1

N/A; this is the first release.

### Changes to _cmu_ in v0.8.1

N/A; this is the first release.

### Changes to other files in v0.8.1

`generators.py`: Fixed an exception that triggered by the Custom Resource Definition view when encountering an unknown API.
`kubernetes_resources.py`: Added API-signature for `ImageCache.kubefledged.io`.
`docs/Development.md`: Updated the section about the Coding Standard. Added `tests/gentests` to the list of unit-tests.
`parsers/kube-fledged.yaml`: Parser-file for `kube-fledge`.
`tests/gentests`: New file. Unit-tests for generators.py.

## Fixed Issues in v0.8.1

N/A; this is the first release.

## Known Regressions in v0.8.1

N/A; this is the first release.

## Known Issues in v0.8.1

* The UI flickers until data has been populated; it can also flicker in certain other scenarios.
* The version data view in the UI does not refresh the version data, and is currently limited to upstream Kubernetes.
  The version data can be refreshed using `cmtadm cv`.
* Installing to the system path is currently not supported.
* The context view doesn't update when selecting a new context (the context still changes; this is purely a cosmetic issue).

## Dependencies for v0.8.1

### Python

| PIP Name       | Minimum Version | Note                                    |
| :------------- | :-------------- | :-------------------------------------- |
| ansible-runner | 2.1.3           | openSUSE/SLES/RHEL, unsupported distros |
| cryptography   |                 | openSUSE, unsupported distros           |
| natsort        | 8.0.2           | openSUSE/SLES/RHEL, unsupported distros |
| paramiko       |                 | openSUSE/SLES/RHEL, unsupported distros |
| PyYAML         | 6.0             | Unsupported distros                     |
| ujson          | 5.4.0           | openSUSE/SLES/RHEL, unsupported distros |
| urllib3        | 1.26.18         | openSUSE/SLES, unsupported distros      |
| validators     | 0.22.0          | openSUSE/SLES/RHEL, unsupported distros |

### Distro Packages

| Package Name           | Distro             |
| :--------------------- | :----------------- |
| ansible                | Debian/Ubuntu/SUSE |
| python3-ansible-runner | Debian/Ubuntu      |
| python3-cryptographya  | Debian/RHEL/Ubuntu |
| python3-natsort        | Debian/Ubuntu      |
| python3-paramiko       | Debian/Ubuntu      |
| python3-pip            | Debian/Ubuntu      |
| python3-pyyaml         | RHEL               |
| python3-ujson          | Debian/Ubuntu      |
| python3-urllib3        | Debian/Ubuntu/RHEL |
| python3-validators     | Debian/Ubuntu      |
| python3-yaml           | Debian/Ubuntu      |
| sshpass                | All                |

### Manual Installation or Unknown Distro Packages

| Software | Distro              |
| :------- | :------------------ |
| ansible  | Unsupported distros |
| sshpass  | Unsupported distros |

## Test Results for v0.8.1

Before release the code quality has been checked with _pylint_, _flake8_, and _mypy_.
The code has been checked for security issues using _bandit_, _regexploit_, and _semgrep_.
The _Ansible_ playbooks have been checked using _ansible-lint_.
YAML-files have been checked using _yamllint_ and validated against predefined schemas.
Unit-test coverage has been measured using _python3-coverage_.

The results of these tests are as follows:

### Bandit Results for v0.8.1

Commandline: `bandit -c .bandit`.
Execute with `make bandit`.

Output:

```
Test results:
        No issues identified.

Code scanned:
        Total lines of code: 67195
        Total lines skipped (#nosec): 15

Run metrics:
        Total issues (by severity):
                Undefined: 0.0
                Low: 0.0
                Medium: 0.0
                High: 0.0
        Total issues (by confidence):
                Undefined: 0.0
                Low: 0.0
                Medium: 0.0
                High: 0.0
```

### Flake8 Results for v0.8.1

Commandline: `flake8 --max-line-length 100 --ignore F841,W503 --statistics`.
Execute with `make flake8`.

Output:

No output.

### mypy Results for v0.8.1

Commandline: `mypy --ignore-missing --disallow-untyped-calls --disallow-untyped-defs --disallow-incomplete-defs --check-untyped-defs --disallow-untyped-decorators`.
Execute with `make mypy-markdown`.

| Source file             | Score                                                   |
| :---------------------- | :------------------------------------------------------ |
| cmt                     | Success: no issues found in 1 source file               |
| cmtadm                  | Success: no issues found in 1 source file               |
| cmt-install             | Success: no issues found in 1 source file               |
| cmtinv                  | Success: no issues found in 1 source file               |
| cmu                     | __Found 611 errors in 2 files (checked 1 source file)__ |
| about.py                | Success: no issues found in 1 source file               |
| ansible_helper.py       | Success: no issues found in 1 source file               |
| ansithemeprint.py       | Success: no issues found in 1 source file               |
| checks.py               | Success: no issues found in 1 source file               |
| cmtio.py                | Success: no issues found in 1 source file               |
| cmtio_yaml.py           | Success: no issues found in 1 source file               |
| cmtlib.py               | Success: no issues found in 1 source file               |
| cmtpaths.py             | Success: no issues found in 1 source file               |
| cmttypes.py             | Success: no issues found in 1 source file               |
| cmtvalidators.py        | Success: no issues found in 1 source file               |
| cni_data.py             | Success: no issues found in 1 source file               |
| commandparser.py        | Success: no issues found in 1 source file               |
| curses_helper.py        | Success: no issues found in 1 source file               |
| datagetters.py          | Success: no issues found in 1 source file               |
| fieldgetters.py         | Success: no issues found in 1 source file               |
| formatters.py           | Success: no issues found in 1 source file               |
| generators.py           | Success: no issues found in 1 source file               |
| helptexts.py            | Success: no issues found in 1 source file               |
| infogetters.py          | Success: no issues found in 1 source file               |
| itemgetters.py          | Success: no issues found in 1 source file               |
| kubernetes_helper.py    | Success: no issues found in 1 source file               |
| kubernetes_resources.py | Success: no issues found in 1 source file               |
| listgetters.py          | Success: no issues found in 1 source file               |
| listgetters_async.py    | Success: no issues found in 1 source file               |
| logparser.py            | __Found 103 errors in 1 file (checked 1 source file)__  |
| networkio.py            | Success: no issues found in 1 source file               |
| objgetters.py           | Success: no issues found in 1 source file               |
| pvtypes.py              | Success: no issues found in 1 source file               |
| reexecutor.py           | Success: no issues found in 1 source file               |

### Pylint Results for v0.8.1

Commandline: `pylint --disable W0511`.
Table generated with `make pylint-strict-markdown`.
Currently all complaints are due to missing function, method, or class docstrings.

Output:

| Source file                  | Score       |
| :--------------------------- | :----       |
| cmt                          | 10.00/10    |
| cmtadm                       | 10.00/10    |
| cmt-install                  | 10.00/10    |
| cmtinv                       | 10.00/10    |
| cmu                          | __9.88/10__ |
| about.py                     | 10.00/10    |
| ansible_helper.py            | 10.00/10    |
| ansithemeprint.py            | 10.00/10    |
| checks.py                    | 10.00/10    |
| cmtio.py                     | 10.00/10    |
| cmtio_yaml.py                | 10.00/10    |
| cmtlib.py                    | 10.00/10    |
| cmtpaths.py                  | 10.00/10    |
| cmttypes.py                  | 10.00/10    |
| cmtvalidators.py             | 10.00/10    |
| cni_data.py                  | 10.00/10    |
| commandparser.py             | 10.00/10    |
| curses_helper.py             | __9.77/10__ |
| datagetters.py               | 10.00/10    |
| fieldgetters.py              | 10.00/10    |
| formatters.py                | 10.00/10    |
| generators.py                | __9.70/10__ |
| helptexts.py                 | 10.00/10    |
| infogetters.py               | 10.00/10    |
| itemgetters.py               | 10.00/10    |
| kubernetes_helper.py         | 10.00/10    |
| kubernetes_resources.py      | 10.00/10    |
| listgetters.py               | __9.78/10__ |
| listgetters_async.py         | 10.00/10    |
| logparser.py                 | __9.92/10__ |
| networkio.py                 | 10.00/10    |
| objgetters.py                | 10.00/10    |
| pvtypes.py                   | 10.00/10    |
| reexecutor.py                | 10.00/10    |

### Regexploit Results for v0.8.1

Commandline: `regexploit`.
Execute with `make regexploit`.

Output:

```
Running regexploit to check for ReDoS attacks

Checking executables
Processed 44 regexes

Checking libraries
Processed 115 regexes
```

### Semgrep Results for v0.8.1

Commandline: `semgrep scan --exclude-rule "generic.secrets.security.detected-generic-secret.detected-generic-secret.semgrep-legacy.30980" --timeout=0 --no-git-ignore`.
Execute with `make semgrep`.

Output:

```
┌──── ○○○ ────┐
│ Semgrep CLI │
└─────────────┘

Scanning 888 files with:

✔ Semgrep OSS
  ✔ Basic security coverage for first-party code vulnerabilities.

✔ Semgrep Code (SAST)
  ✔ Find and fix vulnerabilities in the code you write with advanced scanning and expert security rules.

✘ Semgrep Supply Chain (SCA)
  ✘ Find and fix the reachable vulnerabilities in your OSS dependencies.

  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ 100% 0:00:47


┌──────────────┐
│ Scan Summary │
└──────────────┘
Some files were skipped or only partially analyzed.
  Partially scanned: 5 files only partially analyzed due to parsing or internal Semgrep errors
  Scan skipped: 70 files matching .semgrepignore patterns
  For a full list of skipped files, run semgrep with the --verbose flag.

Ran 483 rules on 818 files: 0 findings.

✨ If Semgrep missed a finding, please send us feedback to let us know!
    See https://semgrep.dev/docs/reporting-false-negatives/
```

### validate_playbooks Results for v0.8.1

Commandline: `ansible-lint`.
Execute with: `make validate_playbooks`.

`Passed: 0 failure(s), 0 warning(s) on 46 files. Last profile that met the validation criteria was 'production'.`

### validate_yaml Results for v0.8.1

Commandline: `tests/validate_yaml`.
Execute with: `make validate_yaml`.

Output:

```
Summary:
     fail: 0
     skip: 1
  success: 640
    total: 641
```

### YAMLlint Results for v0.8.1

Commandline: `yamllint`.
Execute with `make yamllint`.

Output:

No output.

---

* [v0.8.0](#v080)
    * [Downloads](#downloads-for-v080)
        * [Source Code](#source-code-for-v080)
        * [Distro Packages](#distro-packages-for-v080)
    * [General Release Notes](#general-release-notes-for-v080)
    * [Urgent Upgrade Notes](#urgent-upgrade-notes-for-v080)
    * [Changes by Component](#changes-by-component-in-v080)
        * [Changes to _cmt_](#changes-to-cmt-in-v080)
        * [Changes to _cmtadm_](#changes-to-cmtadm-in-v080)
        * [Changes to _cmtinv_](#changes-to-cmtinv-in-v080)
        * [Changes to _cmu_](#changes-to-cmu-in-v080)
    * [Fixed Issues](#fixed-issues-in-v080)
    * [Known Regressions](#known-regressions-in-v080)
    * [Dependencies](#dependencies-for-v080)
    * [Test Results](#test-results-for-v080)
        * [Bandit](#bandit-results-for-v080)
        * [Flake8](#flake8-results-for-v080)
        * [Pylint](#pylint-results-for-v080)
        * [Regexploit](#regexploit-results-for-v080)
        * [Semgrep](#semgrep-results-for-v080)
        * [validate_playbooks](#validate_playbooks-results-for-v080)
        * [validate_yaml](#validate_yaml-results-for-v080)
        * [YAMLlint](#yamllint-results-for-v080)

# v0.8.0

## Downloads for v0.8.0

### Source Code for v0.8.0

CMT v0.8.0 does not include source code tarballs. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with source code tarballs.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) | `fixme` |
-->

### Distro packages for v0.8.0

CMT v0.8.0 does not include distro packages. It is just a git tag.
We aim for CMT v0.9.0 to be the first release with distro packages.

<!--
| Filename | sha512 hash |
| :------- | :---------- |
| [fixme](https://fixme) (Debian 11+ amd64 / Ubuntu 22.04+) | `fixme` |
| [fixme](https://fixme) (RHEL 9+ amd64) | `fixme` |
| [fixme](https://fixme) (SLES/openSUSE 15.4+ amd64) | `fixme` |
-->

## General Release Notes for v0.8.0

This is the first tagged release of __Cluster Management Toolkit for Kubernetes__ (CMT).
It provides support for setting up Kubernetes clusters either using templates (recommended)
or step by step.

It also provides tools for managing the underlying hosts (and, optionally, hosts
that are not part of the cluster) using Ansible.

Finally it contains a Curses-based user interface (`cmu`) that provides an overview
of the cluster objects and their relations; for instance the user interface provides
links from the Pod view directly to its controller, config maps, logs, namespace,
secrets, etc.

## Urgent Upgrade Notes for v0.8.0

N/A; this is the first release.

## Changes by Component in v0.8.0

### Changes to _cmt_ in v0.8.0

N/A; this is the first release.

### Changes to _cmtadm_ in v0.8.0

N/A; this is the first release.

### Changes to _cmtinv_ in v0.8.0

N/A; this is the first release.

### Changes to _cmu_ in v0.8.0

N/A; this is the first release.

## Fixed Issues in v0.8.0

N/A; this is the first release.

## Known Regressions in v0.8.0

N/A; this is the first release.

## Known Issues in v0.8.0

* The UI flickers until data has been populated; it can also flicker in certain other scenarios.
* The version data view in the UI does not refresh the version data, and is currently limited to upstream Kubernetes.
  The version data can be refreshed using `cmtadm cv`.
* Installing to the system path is currently not supported.

## Dependencies for v0.8.0

### Python

| PIP Name       | Minimum Version | Note                                    |
| :------------- | :-------------- | :-------------------------------------- |
| ansible-runner | 2.1.3           | openSUSE/SLES/RHEL, unsupported distros |
| cryptography   |                 | openSUSE, unsupported distros           |
| natsort        | 8.0.2           | openSUSE/SLES/RHEL, unsupported distros |
| paramiko       |                 | openSUSE/SLES/RHEL, unsupported distros |
| PyYAML         | 6.0             | Unsupported distros                     |
| ujson          | 5.4.0           | openSUSE/SLES/RHEL, unsupported distros |
| urllib3        | 1.26.18         | openSUSE/SLES, unsupported distros      |
| validators     | 0.22.0          | openSUSE/SLES/RHEL, unsupported distros |

### Distro Packages

| Package Name           | Distro             |
| :--------------------- | :----------------- |
| ansible                | Debian/Ubuntu/SUSE |
| python3-ansible-runner | Debian/Ubuntu      |
| python3-cryptographya  | Debian/RHEL/Ubuntu |
| python3-natsort        | Debian/Ubuntu      |
| python3-paramiko       | Debian/Ubuntu      |
| python3-pip            | Debian/Ubuntu      |
| python3-pyyaml         | RHEL               |
| python3-ujson          | Debian/Ubuntu      |
| python3-urllib3        | Debian/Ubuntu/RHEL |
| python3-validators     | Debian/Ubuntu      |
| python3-yaml           | Debian/Ubuntu      |
| sshpass                | All                |

### Manual Installation or Unknown Distro Packages

| Software | Distro              |
| :------- | :------------------ |
| ansible  | Unsupported distros |
| sshpass  | Unsupported distros |

## Test Results for v0.8.0

Before release the code quality has been checked with _pylint_, _flake8_, and _mypy_.
The code has been checked for security issues using _bandit_, _regexploit_, and _semgrep_.
The _Ansible_ playbooks have been checked using _ansible-lint_.
YAML-files have been checked using _yamllint_ and validated against predefined schemas.
Unit-test coverage has been measured using _python3-coverage_.

The results of these tests are as follows:

### Bandit Results for v0.8.0

Commandline: `bandit -c .bandit`.
Execute with `make bandit`.

Output:

```
Test results:
        No issues identified.

Code scanned:
        Total lines of code: 66629
        Total lines skipped (#nosec): 15

Run metrics:
        Total issues (by severity):
                Undefined: 0.0
                Low: 0.0
                Medium: 0.0
                High: 0.0
        Total issues (by confidence):
                Undefined: 0.0
                Low: 0.0
                Medium: 0.0
                High: 0.0
```

### Flake8 Results for v0.8.0

Commandline: `flake8 --max-line-length 100 --ignore F841,W503 --statistics`.
Execute with `make flake8`.

Output:

No output.

### mypy Results for v0.8.0

Commandline: `mypy --ignore-missing --disallow-untyped-calls --disallow-untyped-defs --disallow-incomplete-defs --check-untyped-defs --disallow-untyped-decorators`.
Execute with `make mypy-markdown`.

| Source file             | Score                                                   |
| :---------------------- | :------------------------------------------------------ |
| cmt                     | Success: no issues found in 1 source file               |
| cmtadm                  | Success: no issues found in 1 source file               |
| cmt-install             | Success: no issues found in 1 source file               |
| cmtinv                  | Success: no issues found in 1 source file               |
| cmu                     | __Found 611 errors in 2 files (checked 1 source file)__ |
| about.py                | Success: no issues found in 1 source file               |
| ansible_helper.py       | Success: no issues found in 1 source file               |
| ansithemeprint.py       | Success: no issues found in 1 source file               |
| checks.py               | Success: no issues found in 1 source file               |
| cmtio.py                | Success: no issues found in 1 source file               |
| cmtio_yaml.py           | Success: no issues found in 1 source file               |
| cmtlib.py               | Success: no issues found in 1 source file               |
| cmtlog.py               | __Found 18 errors in 1 file (checked 1 source file)__   |
| cmtpaths.py             | Success: no issues found in 1 source file               |
| cmttypes.py             | Success: no issues found in 1 source file               |
| cmtvalidators.py        | Success: no issues found in 1 source file               |
| cni_data.py             | Success: no issues found in 1 source file               |
| commandparser.py        | Success: no issues found in 1 source file               |
| curses_helper.py        | Success: no issues found in 1 source file               |
| datagetters.py          | Success: no issues found in 1 source file               |
| fieldgetters.py         | Success: no issues found in 1 source file               |
| formatters.py           | Success: no issues found in 1 source file               |
| generators.py           | Success: no issues found in 1 source file               |
| helptexts.py            | Success: no issues found in 1 source file               |
| infogetters.py          | Success: no issues found in 1 source file               |
| itemgetters.py          | Success: no issues found in 1 source file               |
| kubernetes_helper.py    | Success: no issues found in 1 source file               |
| kubernetes_resources.py | Success: no issues found in 1 source file               |
| listgetters.py          | Success: no issues found in 1 source file               |
| listgetters_async.py    | Success: no issues found in 1 source file               |
| logparser.py            | __Found 103 errors in 1 file (checked 1 source file)__  |
| networkio.py            | Success: no issues found in 1 source file               |
| objgetters.py           | Success: no issues found in 1 source file               |
| pvtypes.py              | Success: no issues found in 1 source file               |
| reexecutor.py           | Success: no issues found in 1 source file               |

### Pylint Results for v0.8.0

Commandline: `pylint --disable W0511`.
Table generated with `make pylint-strict-markdown`.
Currently all complaints are due to missing function, method, or class docstrings.

Output:

| Source file                  | Score       |
| :--------------------------- | :----       |
| cmt                          | 10.00/10    |
| cmtadm                       | 10.00/10    |
| cmt-install                  | 10.00/10    |
| cmtinv                       | 10.00/10    |
| cmu                          | __9.88/10__ |
| about.py                     | 10.00/10    |
| ansible_helper.py            | 10.00/10    |
| ansithemeprint.py            | 10.00/10    |
| checks.py                    | 10.00/10    |
| cmtio.py                     | 10.00/10    |
| cmtio_yaml.py                | 10.00/10    |
| cmtlib.py                    | 10.00/10    |
| cmtpaths.py                  | 10.00/10    |
| cmttypes.py                  | 10.00/10    |
| cmtvalidators.py             | 10.00/10    |
| cni_data.py                  | 10.00/10    |
| commandparser.py             | 10.00/10    |
| curses_helper.py             | __9.77/10__ |
| datagetters.py               | 10.00/10    |
| fieldgetters.py              | 10.00/10    |
| formatters.py                | 10.00/10    |
| generators.py                | __9.66/10__ |
| helptexts.py                 | 10.00/10    |
| infogetters.py               | 10.00/10    |
| itemgetters.py               | 10.00/10    |
| kubernetes_helper.py         | 10.00/10    |
| kubernetes_resources.py      | 10.00/10    |
| listgetters.py               | __9.78/10__ |
| listgetters_async.py         | 10.00/10    |
| logparser.py                 | __9.92/10__ |
| networkio.py                 | 10.00/10    |
| objgetters.py                | 10.00/10    |
| pvtypes.py                   | 10.00/10    |
| reexecutor.py                | 10.00/10    |

### Regexploit Results for v0.8.0

Commandline: `regexploit`.
Execute with `make regexploit`.

Output:

```
Running regexploit to check for ReDoS attacks

Checking executables
Processed 44 regexes

Checking libraries
Processed 115 regexes
```

### Semgrep Results for v0.8.0

Commandline: `semgrep scan --exclude-rule "generic.secrets.security.detected-generic-secret.detected-generic-secret.semgrep-legacy.30980" --timeout=0 --no-git-ignore`.
Execute with `make semgrep`.

Output:

```
┌──── ○○○ ────┐
│ Semgrep CLI │
└─────────────┘

Scanning 886 files with:

✔ Semgrep OSS
  ✔ Basic security coverage for first-party code vulnerabilities.

✔ Semgrep Code (SAST)
  ✔ Find and fix vulnerabilities in the code you write with advanced scanning and expert security rules.

✘ Semgrep Supply Chain (SCA)
  ✘ Find and fix the reachable vulnerabilities in your OSS dependencies.

  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ 100% 0:00:48


┌──────────────┐
│ Scan Summary │
└──────────────┘
Some files were skipped or only partially analyzed.
  Partially scanned: 5 files only partially analyzed due to parsing or internal Semgrep errors
  Scan skipped: 70 files matching .semgrepignore patterns
  For a full list of skipped files, run semgrep with the --verbose flag.

Ran 483 rules on 816 files: 0 findings.

✨ If Semgrep missed a finding, please send us feedback to let us know!
    See https://semgrep.dev/docs/reporting-false-negatives/
```

### validate_playbooks Results for v0.8.0

Commandline: `ansible-lint`.
Execute with: `make validate_playbooks`.

`Passed: 0 failure(s), 0 warning(s) on 46 files. Last profile that met the validation criteria was 'production'.`

### validate_yaml Results for v0.8.0

Commandline: `tests/validate_yaml`.
Execute with: `make validate_yaml`.

Output:

```
Summary:
     fail: 0
     skip: 1
  success: 639
    total: 640
```

### YAMLlint Results for v0.8.0

Commandline: `yamllint`.
Execute with `make yamllint`.

Output:

No output.
