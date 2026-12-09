# infrastructure-loggy
Loggy Jr. for ASF Infra

To enable via `pipservice`, add the following yaml to the applicable node/role yaml file:


~~~yaml
pipservice:
  loggy:
    tag: master
~~~
## Running locally

Loggy uses [uv](https://docs.astral.sh/uv/) for dependency management. Dependencies are
declared in `pyproject.toml` and locked in `uv.lock`. From the repository root:

~~~sh
uv run loggy.py
~~~

When changing dependencies, use `uv add` / `uv remove` (or edit `pyproject.toml` and run
`uv lock`) and commit the updated `uv.lock`.

There is a sample YAML config file in this repo. If you are checking out loggy locally, rename this file to `loggy.yaml` and edit accordingly.


As loggy's configuration may contain secrets, you may be required to define this in EYAML.

To do so, make use of pipservice's `custom_yaml_content` feature, like so:

~~~yaml
pipservice::loggy::custom_yaml_content: DEC::GPG[yaml contents go here]
~~~
This will place a new loggy.yaml inside the `/opt/loggy` directory, with the eyaml contents you just defined here.
