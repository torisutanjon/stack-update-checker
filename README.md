# stack-update-checker

Advisory checks send OSV (`api.osv.dev`) and the GitHub Advisory Database (`api.github.com`) installed versions with their package names: unscoped npm names, and scoped names that the npm registry shows without credentials. Private and unknown-origin packages are never sent there. The known exploited list is downloaded from CISA; nothing about the project is sent to it.

Advisory data: [OSV](https://osv.dev) and the [GitHub Advisory Database](https://github.com/advisories) ([CC-BY 4.0](https://creativecommons.org/licenses/by/4.0/)). GitHub requests stay within its [Acceptable Use Policies](https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies); advisories and release notes share one quota of 60 requests per hour per address.
