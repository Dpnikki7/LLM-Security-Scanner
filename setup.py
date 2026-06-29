from setuptools import setup, find_packages

setup(
    name="llm-scanner",
    version="1.0.0",
    description="LLM Security Scanner — OWASP LLM Top 10 Vulnerability Assessment Tool",
    author="LLM Security Team",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    include_package_data=True,
    install_requires=[
        "fastapi>=0.115.0",
        "uvicorn[standard]>=0.32.0",
        "httpx>=0.28.0",
        "rich>=13.9.0",
        "pydantic>=2.10.0",
        "pydantic-settings>=2.7.0",
        "jinja2>=3.1.0",
        "python-multipart>=0.0.12",
        "aiofiles>=24.1.0",
        "typer>=0.15.0",
    ],
    entry_points={
        "console_scripts": [
            "llm-scanner=src.cli.app:main",
        ],
    },
    python_requires=">=3.11",
)
