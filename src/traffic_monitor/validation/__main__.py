def _run() -> int:
    from traffic_monitor.validation.capture_catalog import main as catalog_main

    catalog_main()
    return 0


if __name__ == "__main__":
    raise SystemExit(_run())