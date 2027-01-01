<?php

$finder = new PhpCsFixer\Finder()
    ->in(__DIR__)
    ->exclude(['var', 'tmp', 'config/secrets'])
    ->notPath([
        'config/bundles.php',
        'config/reference.php',
    ])
;

return new PhpCsFixer\Config()
    ->setRiskyAllowed(true)
    ->setRules([
        '@Symfony' => true,
        // Custom preferences
        'no_superfluous_phpdoc_tags' => false,
        'simplified_null_return' => true,
        'no_unused_imports' => true,
        'trailing_comma_in_multiline' => [
            'elements' => ['arrays'],
        ],
        'phpdoc_scalar' => true,
        'phpdoc_single_line_var_spacing' => true,
        'phpdoc_var_without_name' => true,
        'method_argument_space' => [
            'on_multiline' => 'ignore',
        ],
        'trim_array_spaces' => true,
        'single_trait_insert_per_statement' => false,
        'php_unit_method_casing' => [
            'case' => 'camel_case',
        ],
        'single_quote' => true,
        'no_useless_else' => true,
        'no_useless_return' => true,
        'simplified_if_return' => true,
        'yoda_style' => false,
        'no_blank_lines_after_phpdoc' => false,
        'self_accessor' => true,
    ])
    ->setFinder($finder)
;
