from lib.day_window import configured_window


def covers_date(requested):
    return configured_window(requested)["covers_date"]
