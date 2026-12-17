import setuptools
import io
import os


package_root = os.path.abspath(os.path.dirname(__file__))

readme_filename = os.path.join(package_root, 'README.md')
with io.open(readme_filename, encoding='utf-8') as readme_file:
    readme = readme_file.read()


setuptools.setup(
    name="python_kms_hpke",
    version="0.0.12",
    author="Sal Rashid",
    author_email="salrashid123@gmail.com",
    description="AWS and GCP KMS python-cryptography HPKE with Post Quantum Cryptography (ML-KEM)",
    long_description=readme,
    long_description_content_type='text/markdown',
    url="https://github.com/salrashid123/python_kms_hpke",
    install_requires=[
        'pem',
        'asn1tools',
        'cryptography>=50',
    ],
    extras_require={
        'gcp': ['google-cloud-kms', 'google-auth'],
        'aws': ['boto3', 'botocore'],
    },   
    packages=setuptools.find_packages(),
    classifiers=[
        "License :: OSI Approved :: Apache Software License",
        "Operating System :: OS Independent",
        'Development Status :: 3 - Alpha',
        'Intended Audience :: Developers',

        "Programming Language :: Python",
        "Programming Language :: Python :: 3.0",

        "Topic :: Software Development :: Libraries",
        "Topic :: Software Development :: Libraries :: Python Modules",
    ],
)
