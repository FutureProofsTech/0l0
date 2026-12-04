# Sage Path-A checks

Sage 10.10 is installed in `/home/workstation/miniforge3/envs/sage`
(conda-forge) and the script passes via:

```text
tools/sage_v9.sh
```

The same identities are also checked by SymPy and Z3. The script remains
reproducible with `sage formal/sage/range_identity.sage` on any Sage host.
