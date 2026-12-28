{ site, ... }: {
  programs.git = {
    enable = true;
    settings.user.name = site.git.name;
    settings.user.email = site.git.email;

    ignores = [
      "*~"
      "*.swp"
      "*.pyc"
      "*.elc"
      "nohup.out"
      "*.log"
      "*-autoloads.el"
      "dir"
      "*.info"
      ".svn/"
      ".DS_Store"
      "*.iml"
      ".idea/"
      ".direnv/"
      "NEVER-COMMIT"
    ];
  };
}
