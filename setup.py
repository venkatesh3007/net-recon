#!/usr/bin/env python3
"""NetRecon setup script."""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as f:
    long_description = f.read()

with open("requirements.txt", "r", encoding="utf-8") as f:
    requirements = [line.strip() for line in f if line.strip() and not line.startswith("#")]

setup(
    name="netrecon",
    version="1.0.0",
    description="Fast network reconnaissance multi-tool with async port scanning and CVE lookup",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="NetRecon Team",
    author_email="team@netrecon.dev",
    url="https://github.com/netrecon/netrecon",
    packages=find_packages(),
    include_package_data=True,
    package_data={
        "netrecon": ["data/*.json"],
    },
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "netrecon=netrecon.cli:main",
        ],
    },
    python_requires=">=3.10",
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: System Administrators",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        "Operating System :: POSIX :: Linux",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: System :: Networking",
        "Topic :: Security",
    ],
    keywords="network reconnaissance port-scanner security pentesting",
)