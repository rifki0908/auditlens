from setuptools import setup, find_packages
from pathlib import Path

this_dir = Path(__file__).parent
long_description = (this_dir / "README.md").read_text(encoding="utf-8")

setup(
    name="auditlens",
    version="1.0.0",
    description="Scan Git repo commit histories for sensitive data leaks",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="AuditLens Contributors",
    license="MIT",
    url="https://github.com/rifki0908/auditlens",
    packages=find_packages(exclude=["tests*"]),
    python_requires=">=3.9",
    install_requires=[
        "click>=8.1.0,<9.0.0",
        "pyyaml>=6.0,<7.0",
    ],
    entry_points={
        "console_scripts": [
            "auditlens=auditlens.cli:cli",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security",
        "Topic :: Software Development :: Quality Assurance",
    ],
)
