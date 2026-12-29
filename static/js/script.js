
document.addEventListener("DOMContentLoaded", function () {
    const hero = document.querySelector(".hero");

    if (hero) {
        hero.style.opacity = "0";
        hero.style.transform = "translateY(20px)";

        setTimeout(function () {
            hero.style.transition = "all 0.8s ease";
            hero.style.opacity = "1";
            hero.style.transform = "translateY(0)";
        }, 100);
    }
});
