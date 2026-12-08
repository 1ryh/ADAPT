"""PySide6 desktop GUI of ADAPT (packaged as ``ADAPT.exe``).

Entry point: :func:`adapt.gui.app.run`. Modules:

* ``app``             - QApplication bootstrap (config, logging, theme, icon)
* ``main_window``     - sample queue, analysis options, live log/progress, results
* ``worker``          - QThread running :class:`~adapt.core.pipeline.AnalysisPipeline`
* ``report_view``     - reusable widget showing a ``report.json``
* ``settings_dialog`` - configuration editor (core settings + plugin options)
* ``dialogs``         - physical-host warning, tools, plugins, guide, re-process dialogs
* ``widgets``         - generic tables, JSON tree, log console, path editor
* ``tasks``           - helper to run short blocking calls in a background thread
* ``theme``           - dark / light palettes and semantic colours

Importing this package does not import Qt; the submodules do.
"""
