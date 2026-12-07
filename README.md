

## Quick Start Guide

You can use the `mxmap` tool with the following commands:

### Start an Email Security Scan

```
uv run scan <cc> [--verbose]            # Run from the project root
```

### Provider Classifier

```
uv run classify <cc> [--verbose]        # Run from the project root
```

### Show Test Results

```
python3 -m http.server  # Run from the project root
```

By default, you can view the results at `http://localhost:8000/index.html` (adjust the port number if `http.server` uses a different one).