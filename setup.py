"""Setup configuration for VMM Mobile Recon."""

from setuptools import setup, find_packages

setup(
    name="vmm-mobile-recon",
    version="1.0.0",
    description="AI-powered Android Static Security Testing based on OWASP MASTG",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    author="VMM Security",
    url="https://github.com/vmm-security/vmm-mobile-recon",
    packages=find_packages(),
    python_requires=">=3.10",
    install_requires=[
        "PyYAML>=6.0",
    ],
    extras_require={
        "claude": ["anthropic>=0.40.0"],
        "openai": ["openai>=1.50.0"],
        "all": ["anthropic>=0.40.0", "openai>=1.50.0"],
    },
    entry_points={
        "console_scripts": [
            "vmm-recon=src.main:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
)
