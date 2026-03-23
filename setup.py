from setuptools import setup, find_packages

setup(
    name="aqlmap",
    version="1.0.0",
    description="A tool to extract information from ArangoDB through AQL injection",
    author="Daniel Kachakil - Anvil Secure",
    license="GPL-3.0-or-later",
    packages=find_packages(),
    python_requires=">=3.7",
    install_requires=[
        "requests>=2.25.0",
    ],
    entry_points={
        "console_scripts": [
            "aqlmap=aqlmap.cli:main",
        ],
    },
)
